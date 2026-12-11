"""Client-held credential flows, as a library the CLI and the tests share.

1. connection-info from the gateway
2. sign in with PKCE (DCR, CIMD or org app), or build an API key value
3. exchange the code: directly at the provider, or through the gateway's
   token relay for confidential org apps
4. call tools through the gateway with two headers:
     Authorization: Bearer <gateway JWT>
     X-Upstream-Authorization: <upstream credential>
5. refresh, the same way as the exchange
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import secrets
import threading
import time
import webbrowser
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2 as httpx


class FlowError(Exception):
    pass


class UpstreamAuthRequired(FlowError):
    """The gateway answered 401 upstream_auth_required."""

    def __init__(self, error: dict[str, Any]):
        self.error = error
        auth = error.get("auth") or {}
        self.reason = auth.get("reason")
        super().__init__(error.get("message") or "upstream credential required")


@dataclass
class Credential:
    server_id: str
    method: str
    value: str | None = None  # the full X-Upstream-Authorization value
    access_token: str | None = None
    refresh_token: str | None = None
    expires_at: float | None = None
    client_id: str | None = None
    token_endpoint: str | None = None  # provider endpoint, or None when relayed
    relay_refresh_url: str | None = None
    resource: str | None = None
    scope: str | None = None
    # The authorization server that issued these credentials. They are never
    # used with another one (2026-07-28, SEP-2352).
    issuer: str | None = None
    # Only for a DCR registration whose AS issued this client its own secret.
    client_secret: str | None = None
    # connection-info's credential_binding at sign-in; sent back on every request
    # so the gateway never forwards this credential to a changed server.
    binding: str | None = None

    def header_value(self) -> str:
        if self.value:
            return self.value
        if self.access_token:
            return f"Bearer {self.access_token}"
        raise FlowError("no credential")

    @property
    def expired(self) -> bool:
        return self.expires_at is not None and time.time() > self.expires_at - 30


class Store:
    """Credentials on disk (0600). The user's upstream tokens live only here."""

    def __init__(self, path: Path):
        self.path = path

    def load(self) -> dict[str, Credential]:
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text())
        return {k: Credential(**v) for k, v in data.items()}

    def save(self, creds: dict[str, Credential]) -> None:
        """Written to a file created 0600 from the start (no window where it is
        readable by others), in a 0700 directory, then renamed into place."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        tmp = self.path.with_suffix(".tmp")
        try:
            tmp.unlink()  # O_CREAT keeps an existing file's mode, so never reuse one
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps({k: asdict(v) for k, v in creds.items()}, indent=2))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


@dataclass
class Gateway:
    url: str
    jwt: str
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=30))

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.jwt}"}

    @property
    def user(self) -> str:
        """The JWT's subject (unverified; only used to separate stored credentials)."""
        try:
            payload = self.jwt.split(".")[1]
            return str(json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sub"])
        except (IndexError, ValueError, KeyError):
            return "unknown"

    def store_key(self, server_id: str) -> str:
        """Credentials belong to one person on one gateway: never shared across sign-ins."""
        return f"{self.user}@{self.url}#{server_id}"

    def get(self, path: str) -> Any:
        r = self.http.get(self.url + path, headers=self.headers())
        if r.status_code != 200:
            raise FlowError(f"GET {path}: {r.status_code} {r.text}")
        return r.json()

    def servers(self) -> list[dict[str, Any]]:
        return [s["server"] for s in self.get("/v0.1/servers")["servers"]]

    def resolve(self, name_or_id: str) -> str:
        for s in self.servers():
            meta = s["_meta"]["ai.greenlight/gateway"]
            if name_or_id in (meta["server_id"], s["name"], s["name"].split("/", 1)[1]):
                return meta["server_id"]
        raise FlowError(f"no server {name_or_id!r} granted to you")

    def connection_info(self, server_id: str) -> dict[str, Any]:
        return self.get(f"/api/client/servers/{server_id}/connection-info")


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


def api_key_value(auth: dict[str, Any], fields: dict[str, str]) -> str:
    keys = [f["key"] for f in auth["fields"]]
    missing = [k for k in keys if not fields.get(k)]
    if missing:
        raise FlowError(f"missing fields: {missing}")
    scheme = auth.get("scheme")
    if scheme == "Basic":
        raw = f"{fields[keys[0]]}:{fields[keys[1]]}".encode()
        return "Basic " + base64.b64encode(raw).decode()
    return f"{scheme} {fields[keys[0]]}" if scheme else fields[keys[0]]


# ---------------------------------------------------------------------------
# OAuth with PKCE
# ---------------------------------------------------------------------------


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _loopback_port(uri: str) -> int:
    return urlsplit(uri).port or 80


def _wait_for_code(redirect_uri: str, open_url: str, timeout: float = 300) -> dict[str, str]:
    """Listen on the loopback redirect URI and open the browser."""
    result: dict[str, str] = {}
    done = threading.Event()
    path = urlsplit(redirect_uri).path or "/"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            p = urlsplit(self.path)
            if p.path != path:
                self.send_response(404)
                self.end_headers()
                return
            result.update({k: v[0] for k, v in parse_qs(p.query).items()})
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.end_headers()
            self.wfile.write(b"<p>Signed in. You can close this window.</p>")
            done.set()

        def log_message(self, *a):
            pass

    host = urlsplit(redirect_uri).hostname or "127.0.0.1"
    srv = http.server.HTTPServer((host, _loopback_port(redirect_uri)), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        print(f"Opening the browser to sign in. If it does not open, visit:\n  {open_url}")
        webbrowser.open(open_url)
        if not done.wait(timeout):
            raise FlowError("timed out waiting for the sign-in redirect")
        return result
    finally:
        srv.shutdown()


def _headless_code(http: httpx.Client, url: str, redirect_uri: str) -> dict[str, str]:
    """Sign in without a browser, for dev and test providers only.

    Follows redirects until one points at `redirect_uri`. If the provider shows
    a simple HTML login form whose fields are pre-filled (the mock, and the MCP
    SDK's demo authorization server), the form is submitted as is.
    """
    import html
    import re
    from urllib.parse import urljoin

    method, target, data = "GET", url, None
    for _ in range(10):
        r = http.request(method, target, data=data, follow_redirects=False)
        if r.status_code in (301, 302, 303, 307, 308):
            location = urljoin(target, r.headers["location"])
            if location.startswith(redirect_uri):
                return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
            method, target, data = "GET", location, None
            continue
        form = re.search(r"<form[^>]*action=\"([^\"]+)\"[^>]*>(.*?)</form>", r.text, re.S | re.I)
        if r.status_code == 200 and form:
            fields = {}
            for tag in re.findall(r"<input[^>]*>", form.group(2), re.I):
                name = re.search(r'name="([^"]*)"', tag)
                value = re.search(r'value="([^"]*)"', tag)
                if name:
                    fields[name.group(1)] = html.unescape(value.group(1)) if value else ""
            method, target, data = "POST", urljoin(target, html.unescape(form.group(1))), fields
            continue
        raise FlowError(f"headless sign-in stopped at {r.status_code} {target}: {r.text[:200]}")
    raise FlowError("headless sign-in: too many steps")


def oauth_login(gw: Gateway, server_id: str, info: dict[str, Any], *, headless: bool = False,
                redirect_uri: str | None = None, login_hint: str | None = None) -> Credential:
    auth = info["auth"]
    method = auth["method"]
    o = auth["oauth"]
    http = gw.http
    client_id = o.get("client_id")
    client_secret: str | None = None
    if method == "oauth_dcr":
        redirect_uri = redirect_uri or "http://127.0.0.1:8765/callback"
        # application_type is required since 2026-07-28 (SEP-837): a CLI on a
        # loopback redirect is a native app.
        r = http.post(o["registration_endpoint"], json={
            "client_name": "mcpgw-cli", "application_type": "native", "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"})
        if r.status_code not in (200, 201):
            raise FlowError(f"registration failed: {r.status_code} {r.text}")
        reg = r.json()
        client_id = reg["client_id"]
        client_secret = reg.get("client_secret")
    elif method == "oauth_cimd":
        redirect_uri = redirect_uri or o["redirect_uris"][0]
    else:
        redirect_uri = o["redirect_uri"]
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    params = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": state,
              "code_challenge": challenge, "code_challenge_method": "S256", "resource": o["resource"]}
    if o.get("scope"):
        params["scope"] = o["scope"]
    if login_hint:
        params["login_hint"] = login_hint
    url = o["authorization_endpoint"] + ("&" if "?" in o["authorization_endpoint"] else "?") + urlencode(params)
    got = _headless_code(http, url, redirect_uri) if headless else _wait_for_code(redirect_uri, url)
    if got.get("error"):
        raise FlowError(f"sign-in failed: {got['error']} {got.get('error_description', '')}")
    if got.get("state") != state:
        raise FlowError("state mismatch")
    if got.get("iss") and got["iss"].rstrip("/") != o["issuer"].rstrip("/"):
        raise FlowError("issuer mismatch in the redirect (RFC 9207)")
    exchange = {"grant_type": "authorization_code", "code": got["code"], "code_verifier": verifier,
                "redirect_uri": redirect_uri}
    relay = o.get("token_relay")
    if relay:
        r = http.post(relay["exchange_url"], json=exchange, headers=gw.headers())
    else:
        secret = {"client_secret": client_secret} if client_secret else {}
        r = http.post(o["token_endpoint"], data={**exchange, "client_id": client_id, "resource": o["resource"], **secret},
                      headers={"accept": "application/json"})
    tok = _token_response(r)
    return Credential(
        server_id=server_id, method=method, access_token=tok["access_token"], refresh_token=tok.get("refresh_token"),
        expires_at=time.time() + tok["expires_in"] if tok.get("expires_in") else None, client_id=client_id,
        token_endpoint=None if relay else o["token_endpoint"],
        relay_refresh_url=relay["refresh_url"] if relay else None, resource=o["resource"], scope=o.get("scope"),
        issuer=o["issuer"], client_secret=client_secret, binding=info.get("credential_binding"))


def _token_response(r: httpx.Response) -> dict[str, Any]:
    try:
        tok = r.json()
    except ValueError:
        raise FlowError(f"token endpoint answered {r.status_code}: {r.text[:200]}") from None
    if r.status_code != 200 or "access_token" not in tok:
        raise FlowError(f"token request failed: {r.status_code} {tok}")
    return tok


def refresh(gw: Gateway, cred: Credential) -> Credential:
    if not cred.refresh_token:
        raise FlowError("no refresh token; sign in again")
    if cred.issuer:
        current = (gw.connection_info(cred.server_id)["auth"].get("oauth") or {}).get("issuer")
        if current and current.rstrip("/") != cred.issuer.rstrip("/"):
            raise FlowError(f"the authorization server changed ({cred.issuer} -> {current}); sign in again")
    if cred.relay_refresh_url:
        r = gw.http.post(cred.relay_refresh_url, json={"refresh_token": cred.refresh_token}, headers=gw.headers())
    else:
        r = gw.http.post(cred.token_endpoint, data={"grant_type": "refresh_token", "refresh_token": cred.refresh_token,
                                                    "client_id": cred.client_id, "resource": cred.resource,
                                                    **({"client_secret": cred.client_secret} if cred.client_secret else {})},
                         headers={"accept": "application/json"})
    tok = _token_response(r)
    cred.access_token = tok["access_token"]
    cred.refresh_token = tok.get("refresh_token", cred.refresh_token)
    cred.expires_at = time.time() + tok["expires_in"] if tok.get("expires_in") else None
    return cred


def login(gw: Gateway, server_id: str, *, api_key_fields: dict[str, str] | None = None, headless: bool = False,
          login_hint: str | None = None, redirect_uri: str | None = None) -> Credential:
    info = gw.connection_info(server_id)
    method = info["auth"]["method"]
    if method == "none":
        return Credential(server_id=server_id, method="none")
    if method == "api_key":
        return Credential(server_id=server_id, method=method, value=api_key_value(info["auth"], api_key_fields or {}),
                          binding=info.get("credential_binding"))
    return oauth_login(gw, server_id, info, headless=headless, login_hint=login_hint, redirect_uri=redirect_uri)


# ---------------------------------------------------------------------------
# Calling tools
# ---------------------------------------------------------------------------


async def with_session(gw: Gateway, server_id: str, cred: Credential | None,
                       fn: Callable, elicit: Callable[[str, dict], dict] | None = None) -> Any:
    """Open an MCP connection through the gateway and run `fn(client)`.

    Uses the SDK's `Client` in `auto` mode: `server/discover` (2026-07-28)
    first, falling back to the `initialize` handshake, so one client works with
    every revision the gateway relays.
    """
    import mcp_types as types
    from mcp.client.client import Client
    from mcp.client.streamable_http import streamable_http_client

    headers = gw.headers()
    if cred and cred.method != "none":
        headers["X-Upstream-Authorization"] = cred.header_value()
        if cred.binding:
            headers["X-Upstream-Credential-Binding"] = cred.binding

    async def on_elicit(context, params):  # noqa: ANN001
        answer = (elicit or _stdin_elicit)(params.message, getattr(params, "requested_schema", {}) or {})
        return types.ElicitResult(action="accept", content=answer)

    seen: list[dict[str, Any]] = []

    async def watch(resp: httpx.Response) -> None:
        # The SDK reports any HTTP error generically; keep the gateway's answer.
        if resp.status_code == 401 and resp.headers.get("www-authenticate", "").startswith("X-Upstream-Authorization"):
            await resp.aread()
            try:
                seen.append(resp.json()["error"])
            except (ValueError, KeyError):
                pass

    async with httpx.AsyncClient(headers=headers, timeout=60, event_hooks={"response": [watch]}) as http:
        transport = streamable_http_client(f"{gw.url}/mcp/{server_id}", http_client=http)
        try:
            async with Client(transport, mode="auto", elicitation_callback=on_elicit, cache=None) as client:
                return await fn(client)
        except Exception:
            if seen:
                raise UpstreamAuthRequired(seen[0]) from None
            raise


def _stdin_elicit(message: str, schema: dict) -> dict:
    print(message)
    out = {}
    for name in (schema.get("properties") or {}):
        out[name] = input(f"  {name}: ")
    return out
