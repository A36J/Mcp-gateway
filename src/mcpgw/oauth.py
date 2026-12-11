"""Client-held upstream credentials: connection-info, token relay, CIMD.

The gateway is the source of truth for OAuth endpoints: it discovers them,
checks PKCE and the sign-in host pin, and tells the client what to use. The
client then signs in and holds the token. The gateway stores no token.
Confidential org apps exchange and refresh through the relay so their client
secret never leaves the gateway.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx2 as httpx

from .limits import MAX_METADATA_BYTES, NO_COMPRESSION, ResponseTooLarge, UnsupportedEncoding, read_bounded
from .netsafe import NetPolicy, is_policy_refusal
from .servers import (
    ApiKeyConfig,
    CimdConfig,
    DcrConfig,
    NoneConfig,
    OrgAppConfig,
    ServerError,
    ServerService,
    credential_binding,
    parse_auth_config,
    same_host,
    upstream_header,
)
from .upstream.discovery import DiscoveryError, OAuthDiscovery, discover_oauth


class OAuthService:
    def __init__(self, *, servers: ServerService, http: httpx.AsyncClient, policy: NetPolicy, public_url: str,
                 cimd_redirect_uris: list[str], cimd_client_name: str, cache_seconds: int = 60):
        self.servers = servers
        self.http = http
        self.policy = policy
        self.public_url = public_url
        self.cimd_redirect_uris = cimd_redirect_uris
        self.cimd_client_name = cimd_client_name
        self.cache_seconds = cache_seconds
        self._cache: dict[tuple, tuple[float, OAuthDiscovery]] = {}

    # ------------------------------------------------------------------

    @property
    def cimd_url(self) -> str:
        return f"{self.public_url}/oauth/client-metadata.json"

    def cimd_document(self) -> dict[str, Any]:
        return {
            "client_id": self.cimd_url,
            "client_name": self.cimd_client_name,
            "client_uri": self.public_url,
            "redirect_uris": self.cimd_redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }

    def mcp_url(self, server_id: str) -> str:
        return f"{self.public_url}/mcp/{server_id}"

    # ------------------------------------------------------------------

    async def _discover(self, row) -> OAuthDiscovery:
        key = (str(row["id"]), row["url"], str(row["oauth_endpoints"]))
        hit = self._cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        try:
            d = await discover_oauth(self.http, row["url"], self.policy, explicit=row["oauth_endpoints"])
        except DiscoveryError as e:
            raise ServerError(502, "discovery_failed" if e.code != "unsafe_url" else "unsafe_url", e.message) from None
        if not d.as_metadata.s256:
            raise ServerError(502, "pkce_s256_unsupported",
                              "the authorization server does not advertise PKCE S256; it is refused")
        self._cache[key] = (time.monotonic() + self.cache_seconds, d)
        return d

    async def _pinned(self, row, d: OAuthDiscovery) -> dict[str, Any]:
        pin = await self.servers.check_pin(row, d.as_metadata.sign_in_host)
        if not pin["proceed"]:
            raise ServerError(403, "sign_in_host_mismatch",
                              f"sign-in host changed from {pin['expected_host']} to {pin['current_host']}; "
                              "an admin must re-confirm it", sign_in=pin)
        return pin

    async def connection_info(self, row) -> dict[str, Any]:
        cfg = parse_auth_config(row["auth_config"])
        sid = str(row["id"])
        out: dict[str, Any] = {
            "server": {"id": sid, "slug": row["slug"], "title": row["title"]},
            "mcp_url": self.mcp_url(sid),
            "upstream_credential_header": "X-Upstream-Authorization",
            # Send back in X-Upstream-Credential-Binding with every request.
            "credential_binding": credential_binding(row),
            # Tool annotations are untrusted hints unless the admin vouches for this server.
            "trusted_annotations": bool(row["trusted_annotations"]),
            "upstream_header": upstream_header(cfg),
            "auth": {"method": cfg.method},
        }
        if isinstance(cfg, NoneConfig):
            return out
        if isinstance(cfg, ApiKeyConfig):
            out["auth"].update({
                "header": cfg.header, "scheme": cfg.scheme,
                "fields": [f.model_dump() for f in cfg.fields],
                "help": cfg.help, "prerequisites": cfg.prerequisites,
                "value_format": _api_key_format(cfg),
            })
            return out
        d = await self._discover(row)
        pin = await self._pinned(row, d)
        asm = d.as_metadata
        scopes = cfg.scopes or d.scopes_supported
        oauth: dict[str, Any] = {
            "issuer": asm.issuer,
            "authorization_endpoint": asm.authorization_endpoint,
            "token_endpoint": asm.token_endpoint,
            "scopes": scopes,
            "scope": " ".join(scopes),
            "resource": d.resource,
            "code_challenge_method": "S256",
            "response_type": "code",
        }
        if asm.iss_parameter_supported is not None:
            # Clients must refuse a redirect without iss when this is true (RFC 9207).
            oauth["authorization_response_iss_parameter_supported"] = asm.iss_parameter_supported
        if isinstance(cfg, CimdConfig):
            oauth.update({"client_id": self.cimd_url, "redirect_uris": self.cimd_redirect_uris,
                          "token_endpoint_auth_method": "none"})
        elif isinstance(cfg, DcrConfig):
            if not asm.registration_endpoint:
                raise ServerError(502, "dcr_unavailable", "the authorization server no longer offers registration")
            oauth.update({"registration_endpoint": asm.registration_endpoint, "token_endpoint_auth_method": "none"})
        elif isinstance(cfg, OrgAppConfig):
            oauth.update({"client_id": cfg.client_id, "redirect_uri": cfg.redirect_uri, "client_type": cfg.client})
            if cfg.client == "confidential":
                base = f"{self.public_url}/api/client/servers/{sid}/oauth"
                oauth.update({
                    "token_endpoint_auth_method": "gateway_relay",
                    "token_relay": {"exchange_url": f"{base}/token", "refresh_url": f"{base}/refresh"},
                })
            else:
                oauth["token_endpoint_auth_method"] = "none"
        out["auth"]["oauth"] = oauth
        # The pin check may have just recorded a manual server's first pin, so
        # bind to the row as it is now.
        out["credential_binding"] = credential_binding(await self.servers.get_row(sid))
        out["auth"]["sign_in"] = {"expected_host": pin["expected_host"], "current_host": pin["current_host"],
                                  "status": pin["status"]}
        return out

    # ------------------------------------------------------------------
    # token relay
    # ------------------------------------------------------------------

    async def relay(self, row, grant: str, body: dict[str, Any]) -> tuple[int, dict[str, Any] | bytes, str]:
        cfg = parse_auth_config(row["auth_config"])
        if not isinstance(cfg, OrgAppConfig) or cfg.client != "confidential":
            raise ServerError(400, "relay_not_applicable",
                              "only confidential org apps use the token relay; other clients talk to the provider")
        secret = self.servers.decrypt_secret(row)
        if not secret:
            raise ServerError(500, "client_secret_missing", "the org app's client secret is not set")
        d = await self._discover(row)
        pin = await self._pinned(row, d)
        asm = d.as_metadata
        # The org's secret goes only to the pinned provider. The pin covers the
        # authorization endpoint's host. A hostile metadata document could keep
        # that host and point token_endpoint elsewhere, so the token endpoint
        # and issuer must share the pinned registrable domain. An unpinned
        # server gets no secret at all (a deliberate tightening; see DESIGN.md §10).
        if pin["status"] == "pending":
            raise ServerError(403, "sign_in_host_unpinned",
                              "this server has no confirmed sign-in host; an admin must confirm one before the "
                              "gateway will send the org app's client secret", sign_in=pin)
        # Exactly the pinned host, or a host an admin confirmed for the token
        # endpoint. Not "the same registrable domain": tenants of a shared IdP
        # domain (acme.okta.com, evil.okta.com) share one. (Review W4.)
        allowed = {pin["expected_host"], *(row["sign_in_token_hosts"] or [])}
        for label, url in (("token_endpoint", asm.token_endpoint), ("issuer", asm.issuer)):
            host = urlsplit(url).hostname or ""
            if not any(same_host(host, a) for a in allowed if a):
                raise ServerError(403, "token_endpoint_mismatch",
                                  f"the {label} host {host!r} is neither the pinned sign-in host nor a token host an "
                                  "admin confirmed; the client secret is not sent")

        form: dict[str, str] = {"client_id": cfg.client_id, "resource": d.resource}
        if grant == "authorization_code":
            code, verifier, redirect = body.get("code"), body.get("code_verifier"), body.get("redirect_uri")
            if not isinstance(code, str) or not code:
                raise ServerError(400, "invalid_request", "code is required")
            if not isinstance(verifier, str) or not (43 <= len(verifier) <= 128):
                raise ServerError(400, "invalid_request", "a PKCE code_verifier (43-128 chars) is required")
            if redirect is not None and redirect != cfg.redirect_uri:
                raise ServerError(400, "invalid_request", "redirect_uri does not match the server's org app")
            form.update({"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                         "redirect_uri": cfg.redirect_uri})
        elif grant == "refresh_token":
            token = body.get("refresh_token")
            if not isinstance(token, str) or not token:
                raise ServerError(400, "invalid_request", "refresh_token is required")
            form.update({"grant_type": "refresh_token", "refresh_token": token})
            if isinstance(body.get("scope"), str):
                form["scope"] = body["scope"]
        else:
            raise ServerError(400, "unsupported_grant_type", grant)

        method = cfg.token_endpoint_auth_method or (
            "client_secret_post" if "client_secret_post" in asm.token_endpoint_auth_methods
            or not asm.token_endpoint_auth_methods else "client_secret_basic")
        headers = {"accept": "application/json", "content-type": "application/x-www-form-urlencoded"}
        if method == "client_secret_basic":
            pair = f"{quote(cfg.client_id, safe='')}:{quote(secret, safe='')}"
            headers["authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            form["client_secret"] = secret
        try:
            req = self.http.build_request("POST", asm.token_endpoint, data=form, headers={**headers, **NO_COMPRESSION})
            r = await self.http.send(req, stream=True, follow_redirects=False)
            try:
                content = await read_bounded(r, MAX_METADATA_BYTES)
            finally:
                await r.aclose()
        except httpx.HTTPError as e:
            code = "unsafe_url" if is_policy_refusal(e) else "token_endpoint_unreachable"
            raise ServerError(502, code, f"cannot reach the token endpoint: {type(e).__name__}") from None
        except (ResponseTooLarge, UnsupportedEncoding):
            raise ServerError(502, "token_endpoint_bad_response", "the token endpoint's response was refused") from None
        # Returned as is, never stored or logged.
        ctype = r.headers.get("content-type", "application/json")
        try:
            return r.status_code, json.loads(content), ctype
        except ValueError:
            return r.status_code, content, ctype


def _api_key_format(cfg: ApiKeyConfig) -> str:
    if cfg.scheme == "Basic":
        return "Basic base64(<{}>:<{}>)".format(cfg.fields[0].key, cfg.fields[1].key)
    if cfg.scheme:
        return f"{cfg.scheme} <{cfg.fields[0].key}>"
    return f"<{cfg.fields[0].key}>"
