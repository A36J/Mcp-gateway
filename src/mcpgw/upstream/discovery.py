"""Upstream discovery: connect probe, protected-resource metadata (RFC 9728)
and authorization-server metadata (RFC 8414 / OpenID Connect Discovery).

Every URL fetched here goes through the caller's SafeTransport client, so the
network policy applies to the MCP URL, to every redirect and to every URL
that metadata names (resource_metadata, authorization servers, endpoints).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx2 as httpx

from ..limits import (
    MAX_JSON_BYTES,
    MAX_METADATA_BYTES,
    NO_COMPRESSION,
    ResponseTooLarge,
    UnsupportedEncoding,
    iter_bounded,
    read_bounded,
)
from ..netsafe import NetPolicy, UnsafeURLError, is_policy_refusal
from ..servers import sign_in_differs
from . import protocol as P

ACCEPT = "application/json, text/event-stream"


class DiscoveryError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# WWW-Authenticate
# ---------------------------------------------------------------------------

_PARAM = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))')


def parse_www_authenticate(value: str | None) -> dict[str, str]:
    if not value:
        return {}
    out: dict[str, str] = {}
    for m in _PARAM.finditer(value):
        out.setdefault(m.group(1).lower(), m.group(2) if m.group(2) is not None else m.group(3))
    return out


# ---------------------------------------------------------------------------
# Connect probe
# ---------------------------------------------------------------------------


@dataclass
class ConnectResult:
    ok: bool
    status: int | None = None
    protocol_version: str | None = None
    era: str | None = None  # "modern" | "handshake"
    server_info: dict[str, Any] | None = None
    tools: list[dict[str, Any]] | None = None
    www_authenticate: str | None = None
    error: str | None = None


async def _read_jsonrpc(resp: httpx.Response, want_id: Any) -> dict[str, Any] | None:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        async for ev in P.parse_sse(iter_bounded(resp, MAX_JSON_BYTES), max_event=MAX_JSON_BYTES):
            msg = ev.json()
            if isinstance(msg, dict) and msg.get("id") == want_id and P.is_response(msg):
                return msg
        return None
    body = await read_bounded(resp, MAX_JSON_BYTES)
    try:
        msg = json.loads(body)
    except ValueError:
        return None
    if isinstance(msg, list):
        msg = next((m for m in msg if isinstance(m, dict) and m.get("id") == want_id), None)
    return msg if isinstance(msg, dict) else None


async def _post(client: httpx.AsyncClient, url: str, body: dict, headers: dict[str, str]) -> tuple[httpx.Response, dict | None]:
    req = client.build_request("POST", url, json=body, headers={"accept": ACCEPT, **NO_COMPRESSION, **headers})
    resp = await client.send(req, stream=True, follow_redirects=False)
    try:
        if resp.status_code >= 300:
            return resp, None
        try:
            return resp, await _read_jsonrpc(resp, body.get("id"))
        except (ResponseTooLarge, UnsupportedEncoding):
            return resp, None
    finally:
        await resp.aclose()


async def list_tools(client: httpx.AsyncClient, url: str, headers: dict[str, str] | None = None) -> ConnectResult:
    """Connect without (or with the given) credentials and list tools.

    Tries `server/discover` at the newest revision first; anything that is not
    a positive modern answer falls back to the `initialize` handshake.
    """
    headers = dict(headers or {})
    try:
        res = await _try_modern(client, url, headers)
        if res is None:
            res = await _try_handshake(client, url, headers)
        return res
    except UnsafeURLError as e:
        return ConnectResult(ok=False, error=f"refused by network policy: {e}")
    except httpx.HTTPError as e:
        if is_policy_refusal(e):
            return ConnectResult(ok=False, error=str(e))
        return ConnectResult(ok=False, error=f"{type(e).__name__}: {e}")


def _auth_fail(resp: httpx.Response) -> ConnectResult:
    return ConnectResult(ok=False, status=resp.status_code, www_authenticate=resp.headers.get("www-authenticate"),
                         error="authentication required" if resp.status_code == 401 else f"HTTP {resp.status_code}")


async def _try_modern(client, url, headers) -> ConnectResult | None:
    v = P.LATEST_MODERN
    h = {**headers, "mcp-protocol-version": v}
    resp, msg = await _post(client, url, {"jsonrpc": "2.0", "id": 1, "method": "server/discover",
                                          "params": {"_meta": P.modern_meta(v)}},
                            {**h, "mcp-method": "server/discover"})
    if resp.status_code in (401, 403):
        return _auth_fail(resp)
    err = (msg or {}).get("error") if isinstance((msg or {}).get("error"), dict) else None
    if err and err.get("code") in P.MODERN_ERRORS:
        # A modern server rejected our probe: report it, do not downgrade.
        return ConnectResult(ok=False, status=resp.status_code, era="modern", protocol_version=v,
                             error=f"server/discover failed: {err.get('message')}")
    if not msg or "result" not in msg or v not in (msg["result"].get("supportedVersions") or []):
        return None  # not positive modern evidence: fall back
    server_info = (msg["result"].get("_meta") or {}).get(P.SERVER_INFO_META_KEY)
    tools: list[dict] = []
    cursor = None
    for i in range(50):
        params: dict[str, Any] = {"_meta": P.modern_meta(v)}
        if cursor:
            params["cursor"] = cursor
        resp, msg = await _post(client, url, {"jsonrpc": "2.0", "id": 2 + i, "method": "tools/list", "params": params},
                                {**h, "mcp-method": "tools/list"})
        if resp.status_code in (401, 403):
            return _auth_fail(resp)
        if not msg or "result" not in msg:
            return ConnectResult(ok=False, status=resp.status_code, era="modern", protocol_version=v,
                                 error=f"tools/list failed: {(msg or {}).get('error') or resp.status_code}")
        tools += msg["result"].get("tools", [])
        cursor = msg["result"].get("nextCursor")
        if not cursor:
            break
    return ConnectResult(ok=True, status=200, era="modern", protocol_version=v, server_info=server_info, tools=tools)


async def _try_handshake(client, url, headers) -> ConnectResult:
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": P.LATEST_HANDSHAKE, "capabilities": {}, "clientInfo": P.GATEWAY_INFO}}
    resp, msg = await _post(client, url, init, headers)
    if resp.status_code in (401, 403):
        return _auth_fail(resp)
    if not msg or "result" not in msg:
        return ConnectResult(ok=False, status=resp.status_code,
                             error=f"initialize failed: {(msg or {}).get('error') or 'HTTP %s' % resp.status_code}")
    version = msg["result"].get("protocolVersion")
    server_info = msg["result"].get("serverInfo")
    if version not in P.HANDSHAKE_VERSIONS:
        return ConnectResult(ok=False, status=resp.status_code, protocol_version=version,
                             error=f"upstream negotiated unsupported protocol version {version!r}")
    h = dict(headers)
    sid = resp.headers.get(P.H_SESSION)
    if sid:
        h[P.H_SESSION] = sid
    if version != "2025-03-26":
        h[P.H_VERSION] = version
    try:
        r = await client.post(url, json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                              headers={"accept": ACCEPT, **h})
        await r.aclose()
        tools: list[dict] = []
        cursor = None
        for i in range(50):
            body: dict[str, Any] = {"jsonrpc": "2.0", "id": 2 + i, "method": "tools/list"}
            if cursor:
                body["params"] = {"cursor": cursor}
            resp, msg = await _post(client, url, body, h)
            if resp.status_code in (401, 403):
                return _auth_fail(resp)
            if not msg or "result" not in msg:
                return ConnectResult(ok=False, status=resp.status_code, era="handshake", protocol_version=version,
                                     error=f"tools/list failed: {(msg or {}).get('error') or resp.status_code}")
            tools += msg["result"].get("tools", [])
            cursor = msg["result"].get("nextCursor")
            if not cursor:
                break
        return ConnectResult(ok=True, status=200, era="handshake", protocol_version=version,
                             server_info=server_info, tools=tools)
    finally:
        if sid:
            try:
                await client.delete(url, headers=h)
            except httpx.HTTPError:
                pass


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


@dataclass
class ResourceMetadata:
    url: str
    resource: str | None
    authorization_servers: list[str]
    scopes_supported: list[str]


@dataclass
class ASMetadata:
    url: str | None  # where it was read; None for explicit endpoints
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str | None = None
    cimd_supported: bool = False
    token_endpoint_auth_methods: list[str] = field(default_factory=list)
    code_challenge_methods: list[str] = field(default_factory=list)
    scopes_supported: list[str] = field(default_factory=list)
    # RFC 9207: the AS puts iss in its authorization responses. None when not
    # known (explicit endpoints from a recipe).
    iss_parameter_supported: bool | None = None

    @property
    def s256(self) -> bool:
        return "S256" in self.code_challenge_methods

    @property
    def sign_in_host(self) -> str:
        return (urlsplit(self.authorization_endpoint).hostname or "").lower()


def _well_known(url: str, suffix: str, *, insert: bool = True) -> str:
    """RFC 8414 / RFC 9728 path insertion: https://h/p -> https://h/.well-known/<suffix>/p"""
    p = urlsplit(url)
    path = p.path.rstrip("/")
    new = f"/.well-known/{suffix}{path}" if insert else f"{path}/.well-known/{suffix}"
    return urlunsplit((p.scheme, p.netloc, new, "", ""))


async def _get_json(client: httpx.AsyncClient, url: str) -> dict | None:
    try:
        req = client.build_request("GET", url, headers={"accept": "application/json", **NO_COMPRESSION,
                                                        "MCP-Protocol-Version": P.LATEST_HANDSHAKE})
        r = await client.send(req, stream=True, follow_redirects=True)
        try:
            if r.status_code != 200:
                return None
            body = await read_bounded(r, MAX_METADATA_BYTES)
        finally:
            await r.aclose()
    except httpx.HTTPError as e:
        if is_policy_refusal(e):
            raise DiscoveryError("unsafe_url", str(e)) from e
        return None
    except (ResponseTooLarge, UnsupportedEncoding):
        return None
    try:
        doc = json.loads(body)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


async def fetch_resource_metadata(client: httpx.AsyncClient, mcp_url: str, www_authenticate: str | None,
                                  policy: NetPolicy) -> ResourceMetadata | None:
    candidates: list[str] = []
    hinted = parse_www_authenticate(www_authenticate).get("resource_metadata")
    if hinted:
        candidates.append(hinted)
    candidates.append(_well_known(mcp_url, "oauth-protected-resource"))
    root = urlunsplit((*urlsplit(mcp_url)[:2], "/.well-known/oauth-protected-resource", "", ""))
    if root not in candidates:
        candidates.append(root)
    for url in candidates:
        await _check(policy, url)
        doc = await _get_json(client, url)
        if not doc or not isinstance(doc.get("authorization_servers"), list):
            continue
        return ResourceMetadata(
            url=url,
            resource=doc.get("resource") if isinstance(doc.get("resource"), str) else None,
            authorization_servers=[s for s in doc["authorization_servers"] if isinstance(s, str)],
            scopes_supported=[s for s in doc.get("scopes_supported") or [] if isinstance(s, str)],
        )
    return None


def as_metadata_candidates(issuer: str) -> list[str]:
    """Spec order (MCP 2025-11-25 authorization §Authorization Server Metadata Discovery)."""
    p = urlsplit(issuer)
    if p.path.strip("/"):
        return [
            _well_known(issuer, "oauth-authorization-server"),
            _well_known(issuer, "openid-configuration"),
            _well_known(issuer, "openid-configuration", insert=False),
        ]
    base = urlunsplit((p.scheme, p.netloc, "", "", ""))
    return [base + "/.well-known/oauth-authorization-server", base + "/.well-known/openid-configuration"]


async def fetch_as_metadata(client: httpx.AsyncClient, issuer: str, policy: NetPolicy) -> ASMetadata | None:
    for url in as_metadata_candidates(issuer):
        await _check(policy, url)
        doc = await _get_json(client, url)
        if not doc or not doc.get("authorization_endpoint") or not doc.get("token_endpoint"):
            continue
        # RFC 8414 §3.3: the metadata must name the issuer it was fetched for.
        # A missing issuer is refused too, so metadata cannot be borrowed.
        if not isinstance(doc.get("issuer"), str) or not issuer_matches(doc["issuer"], issuer):
            continue
        asm = ASMetadata(
            url=url,
            issuer=doc["issuer"],
            authorization_endpoint=doc["authorization_endpoint"],
            token_endpoint=doc["token_endpoint"],
            registration_endpoint=doc.get("registration_endpoint"),
            cimd_supported=doc.get("client_id_metadata_document_supported") is True,
            token_endpoint_auth_methods=list(doc.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]),
            code_challenge_methods=list(doc.get("code_challenge_methods_supported") or []),
            scopes_supported=list(doc.get("scopes_supported") or []),
            iss_parameter_supported=doc.get("authorization_response_iss_parameter_supported") is True,
        )
        for endpoint in (asm.authorization_endpoint, asm.token_endpoint, asm.registration_endpoint):
            if endpoint:
                await _check(policy, endpoint)
        return asm
    return None


async def _check(policy: NetPolicy, url: str) -> None:
    try:
        await policy.check_url(url)
    except UnsafeURLError as e:
        raise DiscoveryError("unsafe_url", f"refused by network policy: {e}") from e


@dataclass
class OAuthDiscovery:
    resource_metadata: ResourceMetadata | None
    as_metadata: ASMetadata
    resource: str  # value for the RFC 8707 `resource` parameter

    @property
    def scopes_supported(self) -> list[str]:
        if self.resource_metadata and self.resource_metadata.scopes_supported:
            return self.resource_metadata.scopes_supported
        return self.as_metadata.scopes_supported


def issuer_matches(advertised: str, expected: str) -> bool:
    """RFC 8414 §3.3: the issuer must be identical, character for character
    (no trailing-slash or case folding) (W13)."""
    return advertised == expected


def resource_matches(mcp_url: str, resource: str) -> bool:
    """RFC 9728 §3.3 / §7.3: the advertised resource must identify this server.

    Same scheme, host and port, and the resource's path must be the MCP URL's
    path or a parent of it on a segment boundary. Otherwise an upstream could
    have users sign in for, and send it tokens meant for, someone else's resource.
    """
    a, b = urlsplit(mcp_url), urlsplit(resource)
    if (a.scheme.lower(), (a.hostname or "").lower(), a.port) != (b.scheme.lower(), (b.hostname or "").lower(), b.port):
        return False
    if b.query or b.fragment:
        return False
    rp = b.path.rstrip("/")
    return rp == "" or a.path.rstrip("/") == rp or a.path.startswith(rp + "/")


def canonical_resource(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path, p.query, ""))


async def discover_oauth(client: httpx.AsyncClient, mcp_url: str, policy: NetPolicy, *,
                         www_authenticate: str | None = None,
                         explicit: dict[str, str] | None = None) -> OAuthDiscovery:
    """Find the authorization server for an MCP URL. Raises DiscoveryError."""
    if explicit:
        asm = ASMetadata(url=None, issuer=explicit["issuer"], authorization_endpoint=explicit["authorization_url"],
                         token_endpoint=explicit["token_url"], code_challenge_methods=["S256"],
                         token_endpoint_auth_methods=["client_secret_post"])
        for u in (asm.authorization_endpoint, asm.token_endpoint):
            await _check(policy, u)
        return OAuthDiscovery(None, asm, canonical_resource(mcp_url))
    if www_authenticate is None:
        www_authenticate = await _unauthenticated_challenge(client, mcp_url)
    prm = await fetch_resource_metadata(client, mcp_url, www_authenticate, policy)
    if prm and prm.resource and not resource_matches(mcp_url, prm.resource):
        raise DiscoveryError("resource_mismatch",
                             f"the server's protected-resource metadata names {prm.resource!r}, "
                             f"which is not {mcp_url!r}; refusing to sign in for another resource")
    issuers = prm.authorization_servers if prm else []
    if not issuers:
        # 2025-03-26 servers have no resource metadata: the authorization
        # server lives at the MCP server's origin.
        p = urlsplit(mcp_url)
        issuers = [urlunsplit((p.scheme, p.netloc, "", "", ""))]
    for issuer in issuers:
        await _check(policy, issuer)
        asm = await fetch_as_metadata(client, issuer, policy)
        if asm:
            resource = prm.resource if prm and prm.resource else canonical_resource(mcp_url)
            return OAuthDiscovery(prm, asm, resource)
    raise DiscoveryError("no_authorization_server", "no authorization server metadata found for this server")


async def _unauthenticated_challenge(client: httpx.AsyncClient, mcp_url: str) -> str | None:
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": P.LATEST_HANDSHAKE, "capabilities": {}, "clientInfo": P.GATEWAY_INFO}}
    try:
        resp, _ = await _post(client, mcp_url, init, {})
    except httpx.HTTPError as e:
        if is_policy_refusal(e):
            raise DiscoveryError("unsafe_url", str(e)) from e
        return None
    sid = resp.headers.get(P.H_SESSION)
    if sid:
        try:
            await client.delete(mcp_url, headers={P.H_SESSION: sid})
        except httpx.HTTPError:
            pass
    return resp.headers.get("www-authenticate") if resp.status_code == 401 else None


# ---------------------------------------------------------------------------
# Detect: the full probe for a manually added server
# ---------------------------------------------------------------------------


async def detect(client: httpx.AsyncClient, url: str, policy: NetPolicy) -> dict[str, Any]:
    try:
        await policy.check_url(url)
    except UnsafeURLError as e:
        raise DiscoveryError("unsafe_url", f"refused by network policy: {e}") from e
    conn = await list_tools(client, url)
    result: dict[str, Any] = {
        "url": url,
        "connect": {k: v for k, v in asdict(conn).items() if k != "www_authenticate"},
        "resource_metadata": None,
        "authorization_server": None,
        "scopes_supported": [],
        "sign_in_host": None,
        "methods": [],
        "suggested_method": None,
    }
    oauth: OAuthDiscovery | None = None
    oauth_error: str | None = None
    if not conn.ok:
        try:
            oauth = await discover_oauth(client, url, policy, www_authenticate=conn.www_authenticate)
        except DiscoveryError as e:
            oauth_error = e.message
    if oauth:
        result["resource_metadata"] = asdict(oauth.resource_metadata) if oauth.resource_metadata else None
        result["authorization_server"] = asdict(oauth.as_metadata)
        result["scopes_supported"] = oauth.scopes_supported
        result["sign_in_host"] = oauth.as_metadata.sign_in_host
        result["resource"] = oauth.resource
        if sign_in_differs(url, result["sign_in_host"]):
            result["sign_in_warning"] = (f"Users will sign in on {result['sign_in_host']}, a different domain from "
                                         f"the MCP server's. Confirm that this is the provider you expect.")
    result["methods"] = evaluate_methods(conn, oauth, oauth_error)
    usable = [m["method"] for m in result["methods"] if m["usable"]]
    result["suggested_method"] = next((m for m in ("none", "oauth_cimd", "oauth_dcr", "oauth_org_app", "api_key") if m in usable), "api_key")
    return result


def evaluate_methods(conn: ConnectResult, oauth: OAuthDiscovery | None, oauth_error: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    out.append({"method": "none", "usable": conn.ok,
                "reason": None if conn.ok else f"connecting without credentials failed: {conn.error}"})
    asm = oauth.as_metadata if oauth else None
    no_as = oauth_error or "no OAuth authorization server found"
    pkce = "the authorization server does not advertise PKCE S256 (code_challenge_methods_supported)"

    def oauth_option(method: str, ok: bool, why: str, **extra: Any) -> dict[str, Any]:
        if asm is None:
            return {"method": method, "usable": False, "reason": no_as if not conn.ok else "the server needs no auth"}
        if not asm.s256:
            return {"method": method, "usable": False, "reason": pkce}
        return {"method": method, "usable": ok, "reason": None if ok else why, **extra}

    out.append(oauth_option("oauth_cimd", bool(asm and asm.cimd_supported),
                            "the authorization server does not support Client ID Metadata Documents"))
    dcr = oauth_option("oauth_dcr", bool(asm and asm.registration_endpoint),
                       "the authorization server has no registration_endpoint (no DCR)")
    # Deprecated in 2026-07-28 in favour of CIMD; still offered for servers without CIMD.
    dcr["deprecated"] = "DCR is deprecated since MCP 2026-07-28; prefer CIMD where the server supports it"
    out.append(dcr)
    public_ok = bool(asm and "none" in asm.token_endpoint_auth_methods)
    out.append(oauth_option("oauth_org_app", True, "", clients=["public", "confidential"] if public_ok else ["confidential"]))
    out.append({"method": "api_key", "usable": True, "reason": None,
                "note": "No standard advertises API keys; choose the header and scheme the vendor documents.",
                "defaults": {"header": "Authorization", "scheme": "Bearer",
                             "fields": [{"key": "token", "label": "API key", "secret": True}]}})
    return out
