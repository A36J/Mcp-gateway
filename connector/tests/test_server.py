"""The connector on its own, in front of a small scripted gateway."""

import json
import socket
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from connector.server import Connector, FixedKey, KeyUnavailable

KEY = "sk-bf-test"
MESSAGES = "/anthropic/v1/messages"


class Gateway:
    """Records each request, then answers it with ``answer(handler)``."""

    def __init__(self, answer=None, port=0):
        self.requests = []
        self.answer = answer or (lambda handler: reply(handler, 200, b"{}"))
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.gateway = self
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc_info):
        self.server.shutdown()
        self.server.server_close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def handle_request(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.gateway.requests.append(self)
        self.server.gateway.answer(self)

    do_GET = do_POST = do_DELETE = handle_request


def reply(handler, status, body, **headers):
    handler.send_response(status)
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


@contextmanager
def connected(gateway_url, keys=None, **options):
    """A client that carries the token, for a connector in front of ``gateway_url``."""
    with (
        Connector(gateway_url, keys or FixedKey(KEY), **options) as connector,
        httpx.Client(
            base_url=connector.url,
            headers={"Authorization": f"Bearer {connector.token}"},
            timeout=30,
            trust_env=False,
        ) as client,
    ):
        yield client


def unused_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_request_reaches_the_gateway_with_the_key():
    target = "/anthropic/v1/models/a%2Fb?beta=true&q=a%20b"
    body = '{"text": "Zoë"}'.encode()
    with Gateway() as gateway, connected(gateway.url) as client:
        token = client.headers["Authorization"].removeprefix("Bearer ")
        # Anthropic's own header for a key: some clients send it as well.
        headers = {"x-api-key": token, "x-bf-session-id": "s1", "anthropic-version": "2023-06-01"}
        answer = client.post(
            "/", content=body, headers=headers, extensions={"target": target.encode()}
        )

    assert answer.status_code == 200
    [request] = gateway.requests
    assert request.command == "POST"
    assert request.path == target
    assert request.body == body
    assert request.headers.get_all("Authorization") == [f"Bearer {KEY}"]
    assert request.headers.get_all("Host") == [gateway.url.removeprefix("http://")]
    for name in ("x-bf-session-id", "anthropic-version", "user-agent", "accept-encoding"):
        assert request.headers[name] == (headers | dict(client.headers))[name]
    assert token not in str(request.headers)


def test_only_model_requests_turn_off_the_gateways_own_tools():
    with Gateway() as gateway, connected(gateway.url) as client:
        client.post(MESSAGES)
        client.post("/mcp")
        client.get("/health")

    sent = [request.headers["x-bf-mcp-include-clients"] for request in gateway.requests]
    assert sent == ["none", None, None]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong"},
        {"Authorization": "Bearer"},
        {"Authorization": b"Bearer \xe9"},
        {"Authorization": f"Bearer {KEY}"},
    ],
)
def test_no_request_without_the_token(headers):
    with Gateway() as gateway, Connector(gateway.url, FixedKey(KEY)) as connector:
        for path in (MESSAGES, "/mcp", "/health", "/api/users"):
            answer = httpx.get(connector.url + path, headers=headers, trust_env=False)
            assert answer.status_code == 401
    assert gateway.requests == []


@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/api/users",
        "/anthropic",
        "/anthropicx/v1",
        "/mcp/",
        "/mcp/../api/users",
        "/health/x",
        "/anthropic/../api/users",
        "/anthropic/v1/../../api/users",
        "/anthropic/..",
        "/anthropic/%2e%2e/api/users",
        "/anthropic/%2E./api/users",
        "/anthropic/..%2fapi/users",
        "/anthropic/%252e%252e%252fapi/users",
        "/anthropic/..%5capi/users",
        "/anthropic/..\\api/users",
        "/anthropic/..;/api/users",
        "/%61nthropic/../api/users",
        "//api/users",
        "http://127.0.0.1/api/users",
    ],
)
def test_other_paths_are_not_found(target):
    with Gateway() as gateway, connected(gateway.url) as client:
        answer = client.get("/", extensions={"target": target.encode()})
        assert answer.status_code == 404
    assert gateway.requests == []


def test_streamed_answer_arrives_piece_by_piece():
    first_arrived = threading.Event()

    def answer(handler):
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        handler.wfile.write(b"3\r\none\r\n")
        # The second piece is only sent once the client has the first.
        assert first_arrived.wait(20)
        handler.wfile.write(b"3\r\ntwo\r\n0\r\n\r\n")

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        with client.stream("POST", MESSAGES) as streamed:
            pieces = streamed.iter_raw()
            assert next(pieces) == b"one"
            first_arrived.set()
            assert b"".join(pieces) == b"two"
        assert streamed.headers["Content-Type"] == "text/event-stream"


@pytest.mark.parametrize("started", [True, False], ids=["during the answer", "before it"])
def test_closing_the_client_ends_the_upstream_request(started):
    ended = threading.Event()

    def answer(handler):
        if started:
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"3\r\none\r\n")
        handler.connection.settimeout(20)
        try:
            closed = handler.connection.recv(1) == b""
        except ConnectionError:  # Windows may report it this way.
            closed = True
        if closed:
            ended.set()
        handler.close_connection = True

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        if started:
            with client.stream("POST", MESSAGES) as streamed:
                assert next(streamed.iter_raw()) == b"one"
        else:
            with pytest.raises(httpx.ReadTimeout):
                client.post(MESSAGES, timeout=1)
        assert ended.wait(10)


def test_answer_cut_off_by_the_gateway_is_not_passed_off_as_complete():
    def answer(handler):
        handler.send_response(200)
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        handler.wfile.write(b"3\r\none\r\n")
        handler.close_connection = True

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            client.post(MESSAGES)
    assert len(gateway.requests) == 1


@pytest.mark.parametrize("status", [307, 400, 401, 429, 500, 502, 503, 504])
def test_gateways_own_answer_passes_unchanged(status):
    body = b'{"type":"error","error":{"type":"guardrail_intervention","message":"blocked"}}'
    headers = {"Content_Type": "application/json", "Retry_After": "7", "Location": "/elsewhere"}
    with (
        Gateway(lambda handler: reply(handler, status, body, **headers)) as gateway,
        connected(gateway.url) as client,
    ):
        answer = client.post(MESSAGES)

    assert (answer.status_code, answer.content) == (status, body)
    for name, value in headers.items():
        assert answer.headers.get_list(name.replace("_", "-")) == [value]
    assert len(gateway.requests) == 1


def test_short_outage_goes_unnoticed():
    port = unused_port()
    with connected(f"http://127.0.0.1:{port}") as client:
        gateway = None

        def start():
            nonlocal gateway
            gateway = Gateway(port=port).__enter__()

        timer = threading.Timer(2, start)
        timer.start()
        try:
            answer = client.post(MESSAGES, content=b"hello")
        finally:
            timer.join()
            gateway.__exit__()

    assert answer.status_code == 200
    assert [request.body for request in gateway.requests] == [b"hello"]


def test_offline_gateway_gives_a_clear_error():
    address = f"127.0.0.1:{unused_port()}"
    started = time.monotonic()
    with connected(f"http://{address}", connect_wait=1) as client:
        answer = client.post(MESSAGES)

    assert 0.5 < time.monotonic() - started < 10
    assert answer.status_code == 400  # Pi repeats 5xx answers for 3 minutes.
    body = answer.json()
    assert body["type"] == "error"
    assert isinstance(body["error"]["type"], str)
    assert body["error"]["message"] == (
        f"Can't reach the gateway at {address}. "
        "Check your connection, or ask your administrator whether it is running."
    )


def test_requests_in_a_row_wait_for_the_same_outage_once():
    # One prompt asks for the tools twice and for the model once.
    started = time.monotonic()
    with connected(f"http://127.0.0.1:{unused_port()}", connect_wait=4) as client:
        for _ in range(3):
            assert client.post(MESSAGES).status_code == 400
    assert 3 < time.monotonic() - started < 11


def test_slow_answer_is_not_offline():
    def answer(handler):
        time.sleep(1.5)
        reply(handler, 200, b"late")

    with (
        Gateway(answer) as gateway,
        connected(gateway.url, connect_wait=0.5) as client,
    ):
        assert client.post(MESSAGES).content == b"late"
    assert len(gateway.requests) == 1


def test_request_the_gateway_may_have_is_not_sent_again():
    def answer(handler):
        handler.close_connection = True  # Without a word.

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        answer = client.post(MESSAGES)

    assert answer.status_code == 502
    assert answer.json()["type"] == "error"
    assert len(gateway.requests) == 1


class RenewingKeys:
    def __init__(self):
        self.rejected = []

    async def current(self):
        return "sk-bf-old"

    async def renewed(self, rejected):
        self.rejected.append(rejected)
        return "sk-bf-new"


@pytest.mark.parametrize("accepted", ["sk-bf-new", "none of them"])
def test_refused_key_is_renewed_and_the_request_repeated_once(accepted):
    def answer(handler):
        fits = handler.headers["Authorization"] == f"Bearer {accepted}"
        reply(handler, 200 if fits else 401, b"{}")

    keys = RenewingKeys()
    with Gateway(answer) as gateway, connected(gateway.url, keys) as client:
        answer = client.post(MESSAGES, content=b"hello")

    assert answer.status_code == (200 if accepted == "sk-bf-new" else 401)
    assert keys.rejected == ["sk-bf-old"]
    sent = [(request.headers["Authorization"], request.body) for request in gateway.requests]
    assert sent == [("Bearer sk-bf-old", b"hello"), ("Bearer sk-bf-new", b"hello")]


def test_no_key_at_all_says_why():
    class NoKey(RenewingKeys):
        async def current(self):
            raise KeyUnavailable("Sign in again.")

    with Gateway() as gateway, connected(gateway.url, NoKey()) as client:
        answer = client.post(MESSAGES)

    assert answer.status_code == 401
    assert answer.json()["error"]["message"] == "Sign in again."
    assert gateway.requests == []


def test_key_is_never_logged(caplog):
    caplog.set_level(1)

    def answer(handler):
        if handler.path == "/mcp":
            handler.close_connection = True
        else:
            reply(handler, 401, b"{}")

    texts = []
    # The HTTP library quotes a key with a line break in its log, if it gets one.
    for key in (KEY, f"{KEY}\n"):
        with Gateway(answer) as gateway, connected(gateway.url, FixedKey(key)) as client:
            texts += [client.post(MESSAGES).text, client.post("/mcp").text]
    with connected(f"http://127.0.0.1:{unused_port()}", connect_wait=0.5) as client:
        texts.append(client.post(MESSAGES).text)

    assert "send_request_headers" in caplog.text, "the HTTP library's own log isn't there"
    assert KEY not in caplog.text
    assert KEY not in json.dumps(texts)


def test_each_start_has_its_own_token_on_this_computer_only():
    with Gateway() as gateway:
        with Connector(gateway.url, FixedKey(KEY)) as first:
            pass
        with Connector(gateway.url, FixedKey(KEY)) as second:
            assert second.url.startswith("http://127.0.0.1:")
    assert first.token != second.token
    assert len(first.token) >= 43  # 32 bytes in base64.
    with pytest.raises(httpx.ConnectError):
        httpx.get(second.url, trust_env=False)


def test_proxy_settings_are_ignored(monkeypatch):
    # The key goes to the gateway's address and nowhere else.
    for name in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{unused_port()}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    with Gateway() as gateway, connected(gateway.url) as client:
        assert client.post(MESSAGES).status_code == 200
