"""A local address for the gateway, so that the agent never holds the gateway key.

Agents get the connector's address and a token that only works there. The connector
swaps the token for the key, and turns an unreachable gateway into one clear error.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Awaitable, Callable, Coroutine, Iterable
from concurrent.futures import Future
from functools import partial
from typing import Any, Protocol
from urllib.parse import unquote

import anyio
import httpx
import uvicorn
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

logger = logging.getLogger(__name__)

RETRY_CONNECT_EVERY = 0.25
# Even a request that needn't wait gives a far-away gateway this many seconds to connect.
CONNECT_AT_LEAST = 2
# Failures to connect that are at most this many seconds apart belong to one outage.
SAME_OUTAGE = 5
# The only request headers passed on. The gateway takes a key, or an order such as "don't
# log this", from many others, and a new version may add more.
FORWARDED = frozenset(
    b"accept accept-encoding accept-language content-type content-encoding user-agent "
    b"last-event-id x-bf-session-id".split()
)
FORWARDED_PREFIXES = (b"anthropic-", b"mcp-")
NOT_RETURNED = frozenset(b"connection keep-alive trailer transfer-encoding upgrade".split())
# "none" stops the gateway from adding its MCP tools to a model request. Pi offers
# them itself, and can't run the gateway's copies. On /mcp it empties the tool list.
MCP_TOOLS_HEADER = b"x-bf-mcp-include-clients"
# The gateway names the provider it asked, so a refusal with this header is the provider's
# and not about our key.
ASKED_PROVIDER = "x-bifrost-routing-info-provider"
# What the gateway says, with 403, about a key that has expired.
EXPIRED = "virtual key has expired"
# How often a path may be percent-encoded. Real ones are encoded once.
MAX_ENCODINGS = 4
SHORTEST_TOKEN = 32


class KeyUnavailable(Exception):
    """There is no key to use. The message tells the person why, without any key."""


class KeyNotRenewable(KeyUnavailable):
    """There is no better key than the refused one, so the gateway's own refusal says it best."""


class GatewayUnreachable(Exception):
    """The key source couldn't connect to the gateway."""


class SignInUnreachable(Exception):
    """The sign-in service can't be reached, so there is no identity token at the moment."""


# Nothing has been sent after one of these, so trying again is safe.
UNREACHABLE = (httpx.ConnectError, httpx.ConnectTimeout, GatewayUnreachable, SignInUnreachable)


class KeySourceFailed(Exception):
    """The key source had an unexpected problem."""


class UntrustedCertificate(Exception):
    """A certificate can't be verified. The message says whose."""


class KeySource(Protocol):
    async def current(self) -> str:
        """The key to use now."""

    async def renewed(self, rejected: str) -> str:
        """A new key, after the gateway refused ``rejected``."""

    async def finish(self) -> None:
        """Called when the connector stops. A new key on its way should be kept."""


class FixedKey(KeySource):
    """A key that can't be renewed."""

    def __init__(self, value: str) -> None:
        self._value = value

    async def current(self) -> str:
        return self._value

    async def renewed(self, rejected: str) -> str:
        raise KeyNotRenewable("The gateway refused the key, and this key can't be renewed.")


class Connector:
    """Serve the gateway on 127.0.0.1 for the duration of a ``with`` block.

    It takes a free port and a new token at each start. With the ``port`` and ``token`` of
    an earlier start, programs that know that address can go on using it.

    ``connect_wait`` is how many seconds a request waits for a gateway that can't be
    reached before it fails. Requests that follow each other in one outage share the
    wait: a prompt makes several, and the person should see the error after the first.

    ``gateway_url`` must be the address that a ``StoredKey`` got, or the key goes to another
    gateway than the one that gave it out. Every path needs a key, also ``/health``.
    Leaving the block can take about 45 seconds, if a new key is on its way: don't do it on
    the thread of the app's window.
    """

    def __init__(
        self,
        gateway_url: str,
        keys: KeySource,
        *,
        port: int = 0,
        token: str | None = None,
        connect_wait: float = 10,
    ) -> None:
        if token is not None and len(token) < SHORTEST_TOKEN:
            raise ValueError(f"The token must have at least {SHORTEST_TOKEN} characters.")
        try:
            self._gateway = httpx.URL(gateway_url)
        except httpx.InvalidURL:
            self._gateway = httpx.URL()
        if self._gateway.scheme not in ("http", "https") or not self._gateway.host:
            raise ValueError("The gateway's address must be http:// or https:// with a host.")
        self.url = ""  # Both are set at the start.
        self.token = ""
        self._port = port
        self._given_token = token
        self._keys = keys
        self._connect_wait = connect_wait
        self._outage_started = 0.0
        self._last_failure = -math.inf
        self._start_problem: BaseException | None = None

    def __enter__(self) -> Connector:
        self.token = self._given_token or secrets.token_urlsafe(32)
        listener = socket.create_server(("127.0.0.1", self._port))
        self.url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        config = uvicorn.Config(
            self._app,
            interface="asgi3",
            http="h11",
            ws="none",
            lifespan="off",
            log_config=None,  # The program's own logging setup stays as it is.
            log_level="warning",
            access_log=False,
            server_header=False,
            date_header=False,  # The gateway's own is passed on.
            # Longer than clients keep an idle connection, so that they never use one
            # that is being closed here.
            timeout_keep_alive=60,
            timeout_graceful_shutdown=1,
        )
        self._server = Server(config)
        self._thread = threading.Thread(
            target=self._run, args=[listener], name="connector", daemon=True
        )
        self._thread.start()
        while not self._server.started:
            if not self._thread.is_alive():
                raise RuntimeError("The connector didn't start") from self._start_problem
            time.sleep(0.01)
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._server.should_exit = True
        self._thread.join()

    def run[T](self, work: Coroutine[Any, Any, T]) -> Future[T]:
        """Run ``work`` in the connector's thread, where its key source has to be used."""
        return asyncio.run_coroutine_threadsafe(work, self._loop)

    async def check(self) -> tuple[bool, str | None]:
        """Make sure that there is a key. Returns whether the gateway could be reached, and
        what to tell the person if there is no key."""
        try:
            await self._key(self._keys.current)
        except Exception as reason:
            return not isinstance(reason, UNREACHABLE), self._refusal(reason)[2]
        return True, None

    def _run(self, listener: socket.socket) -> None:
        try:
            asyncio.run(self._serve(listener))
        except BaseException as problem:
            if self._server.started:
                raise
            self._start_problem = problem  # Raised by __enter__.
        finally:
            listener.close()

    async def _serve(self, listener: socket.socket) -> None:
        self._loop = asyncio.get_running_loop()
        async with httpx.AsyncClient(
            # Only connecting has a limit: a slow answer doesn't mean offline.
            timeout=httpx.Timeout(None),
            # A new connection for each request. A kept one may be dead, for example
            # after the computer slept, and that only shows once the request is sent.
            limits=httpx.Limits(max_connections=None, max_keepalive_connections=0),
            follow_redirects=False,
            # No proxy: the key goes to the gateway's address only. The certificates
            # named by SSL_CERT_FILE still count.
            trust_env=False,
            verify=httpx.create_ssl_context(),
        ) as self._client:
            await self._server.serve(sockets=[listener])
            await self._keys.finish()

    async def _app(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive)
        if not self._has_token(request):
            answer = error(401, "authentication_error", "The connector's token is missing.")
            await answer(scope, receive, send)
            return
        if not is_allowed(scope["raw_path"]):
            answer = error(404, "not_found_error", "The connector doesn't serve this path.")
            await answer(scope, receive, send)
            return
        try:
            body = await request.body()
        except ClientDisconnect:
            return
        # Once the client has gone, the request to the gateway ends too.
        async with anyio.create_task_group() as group:
            group.start_soon(cancel_on_disconnect, receive, group.cancel_scope)
            await self._forward(scope, body, receive, send)
            group.cancel_scope.cancel()

    def _has_token(self, request: Request) -> bool:
        sent = request.headers.get("authorization", "").encode()
        return secrets.compare_digest(sent, f"Bearer {self.token}".encode())

    async def _forward(self, scope: Scope, body: bytes, receive: Receive, send: Send) -> None:
        try:
            answer = await self._ask_gateway(scope, body)
        except Exception as reason:
            await error(*self._refusal(reason))(scope, receive, send)
            return

        try:
            dropped = NOT_RETURNED | named_by_connection(answer.headers.raw)
            headers = [
                (name.lower(), value)
                for name, value in answer.headers.raw
                if name.lower() not in dropped
            ]
            await send(
                {"type": "http.response.start", "status": answer.status_code, "headers": headers}
            )
            async for piece in answer.aiter_raw():
                await send({"type": "http.response.body", "body": piece, "more_body": True})
            await send({"type": "http.response.body", "body": b""})
        except httpx.TransportError:
            pass  # Without the last message, the client sees that the answer is cut off.
        finally:
            await answer.aclose()

    async def _ask_gateway(self, scope: Scope, body: bytes) -> httpx.Response:
        """The gateway's answer. A refused key is renewed and the request repeated, once."""
        key = await self._key(self._keys.current)
        answer = await self._send(scope, body, key)
        if ASKED_PROVIDER in answer.headers or answer.status_code not in (401, 403):
            return answer
        if answer.status_code == 403:
            content = b"".join([piece async for piece in answer.aiter_raw()])
            # It can only be read once, so what may be passed on is a copy.
            answer = httpx.Response(
                403, headers=answer.headers, stream=httpx.ByteStream(content)
            )
            if not is_about_expired_key(answer.headers, content):
                return answer
        try:
            key = await self._key(partial(self._keys.renewed, key))
        except KeyNotRenewable:
            return answer
        except BaseException:
            await answer.aclose()
            raise
        await answer.aclose()
        return await self._send(scope, body, key)

    async def _key(self, ask: Callable[[], Awaitable[str]]) -> str:
        # Getting a key may need the gateway or the sign-in service.
        return await self._once_reachable(lambda connect_timeout: key_from(ask()))

    async def _send(self, scope: Scope, body: bytes, key: str) -> httpx.Response:
        """Send the request once, as soon as the gateway can be reached."""
        # The HTTP library refuses other values too, but quotes them in its log.
        if not re.fullmatch(r"[!-~]+", key):
            raise KeyUnavailable("The gateway key has characters that a key can't have.")
        path = scope["raw_path"]
        headers = [
            (name, value)
            for name, value in scope["headers"]
            if name in FORWARDED or name.startswith(FORWARDED_PREFIXES)
        ]
        headers.append((b"authorization", b"Bearer " + key.encode()))
        if path.startswith(b"/anthropic/"):
            headers.append((MCP_TOOLS_HEADER, b"none"))
        target = self._gateway.raw_path.rstrip(b"/") + path
        if scope["query_string"]:
            target += b"?" + scope["query_string"]

        async def send(connect_timeout: float) -> httpx.Response:
            request = httpx.Request(
                scope["method"],
                self._gateway,
                headers=headers,
                content=body,
                extensions={
                    # As it came: httpx would tidy up a path that is part of the URL.
                    "target": target,
                    "timeout": {"connect": connect_timeout},
                },
            )
            answer = await self._client.send(request, stream=True)
            self._last_failure = -math.inf
            return answer

        return await self._once_reachable(send)

    async def _once_reachable[T](self, attempt: Callable[[float], Awaitable[T]]) -> T:
        """What ``attempt`` returns. It gets a limit for connecting, in seconds, and is
        repeated while what it needs can't be reached, until the outage's wait is over."""
        now = time.monotonic()
        if now - self._last_failure > SAME_OUTAGE:
            self._outage_started = now
        deadline = self._outage_started + self._connect_wait
        while True:
            try:
                return await attempt(max(deadline - time.monotonic(), CONNECT_AT_LEAST))
            except UNREACHABLE as problem:
                if is_about_certificate(problem):
                    whose = self._unreachable(problem)
                    raise UntrustedCertificate(whose[0].upper() + whose[1:]) from problem
                self._last_failure = time.monotonic()
                if time.monotonic() + RETRY_CONNECT_EVERY >= deadline:
                    raise
            await asyncio.sleep(RETRY_CONNECT_EVERY)

    def _refusal(self, reason: Exception) -> tuple[int, str, str]:
        """The status, type and message of the error for a request that got no answer."""
        if isinstance(reason, KeyUnavailable):
            return 400, "invalid_request_error", str(reason)
        if isinstance(reason, KeySourceFailed):
            return 401, "authentication_error", str(reason)
        if isinstance(reason, UntrustedCertificate):
            message = (
                f"{reason} has a certificate that this computer doesn't trust. "
                "Ask your administrator."
            )
            return 400, "invalid_request_error", message
        if isinstance(reason, UNREACHABLE):
            # 400, because Pi repeats a 5xx answer for 3 minutes.
            message = (
                f"Can't reach {self._unreachable(reason)}. "
                "Check your connection, or ask your administrator whether it is running."
            )
            return 400, "invalid_request_error", message
        if isinstance(reason, httpx.TransportError):
            # The gateway may have acted on the request, so only the client can decide
            # to send it again.
            return 502, "api_error", "The connection to the gateway ended before it answered."
        raise reason

    def _unreachable(self, problem: BaseException) -> str:
        """What couldn't be reached, for a message."""
        if isinstance(problem, SignInUnreachable):
            return "the sign-in service"
        port = self._gateway.port or {"http": 80, "https": 443}[self._gateway.scheme]
        return f"the gateway at {self._gateway.host}:{port}"


class Server(uvicorn.Server):
    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        # Requests under way end as if their clients had left. uvicorn itself would wait
        # for them, then cancel them and log each with a traceback.
        for connection in list(self.server_state.connections):
            connection.transport.abort()
        await super().shutdown(sockets)


async def key_from(asked: Awaitable[str]) -> str:
    """The key source's answer. An unexpected problem's message could quote a key, so only
    its type is told."""
    try:
        return await asked
    except (KeyUnavailable, GatewayUnreachable, SignInUnreachable):
        raise
    except Exception as problem:
        logger.error("Getting the gateway key failed: %s", type(problem).__name__)
        raise KeySourceFailed("The connector couldn't get the gateway key.") from None


def is_about_expired_key(headers: httpx.Headers, content: bytes) -> bool:
    """Whether the body of a 403 is the gateway's refusal of an expired key. Other refusals
    with 403, such as for a disabled key, look the same but for the message."""
    try:
        # The body may be compressed. This response is only made to decode it.
        decoded = httpx.Response(403, headers=headers, content=content).content
        return json.loads(decoded)["error"]["message"] == EXPIRED
    except (httpx.DecodingError, ValueError, KeyError, TypeError):
        return False


def named_by_connection(headers: Iterable[tuple[bytes, bytes]]) -> set[bytes]:
    """The headers that a ``Connection`` header limits to a single connection."""
    return {
        named.strip().lower()
        for name, value in headers
        if name.lower() == b"connection"
        for named in value.split(b",")
    }


def is_about_certificate(problem: BaseException | None) -> bool:
    # Not __cause__: httpcore clears it when it raises an error again.
    while problem and not isinstance(problem, ssl.SSLCertVerificationError):
        problem = problem.__context__
    return problem is not None


def is_allowed(path: bytes) -> bool:
    """Whether the gateway may be asked for ``path``, which is as the client sent it."""
    if path in (b"/mcp", b"/health"):
        return True
    if not path.startswith(b"/anthropic/"):
        return False
    # The gateway must not be led out of /anthropic/, however ".." is written.
    decoded = path.decode("latin-1")
    for _ in range(MAX_ENCODINGS):
        decoded = unquote(decoded)
    if unquote(decoded) != decoded:
        return False
    return not any(part.startswith("..") for part in re.split(r"[/\\]", decoded))


async def cancel_on_disconnect(receive: Receive, scope: anyio.CancelScope) -> None:
    while (await receive())["type"] != "http.disconnect":
        pass
    scope.cancel()


def error(status: int, kind: str, message: str) -> JSONResponse:
    """An error in the form that Anthropic's API uses."""
    body = {"type": "error", "error": {"type": kind, "message": message}}
    return JSONResponse(body, status_code=status)
