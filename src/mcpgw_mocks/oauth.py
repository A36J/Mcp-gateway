"""Mock OAuth server for tests and `docker compose up`. NOT FOR PRODUCTION.

One process hosts:
  * /idp             a dev identity provider that mints the gateway JWTs
                     (GET /idp/dev-token?sub=alice&groups=eng,mcp-admins)
  * /as/main         an authorization server with PKCE S256, DCR, CIMD and a
                     registered confidential client ("org-app") and public
                     client ("org-public")
  * /as/nopkce       the same, but its metadata omits S256 (gateway must refuse)

Authorization is auto-approved (the user is `login_hint`, default "alice"),
so flows can run headless. Access tokens are JWTs with `aud` = the RFC 8707
`resource`, so mock upstreams can check the token was minted for them.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx2 as httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

SCOPES = ["mcp.read", "mcp.write", "offline_access"]


def _b64(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Keys:
    def __init__(self, pem: str | None = None):
        if pem:
            self.key = serialization.load_pem_private_key(pem.encode(), password=None)
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.kid = hashlib.sha256(_b64(nums.n).encode()).hexdigest()[:16]
        self.jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": _b64(nums.n), "e": _b64(nums.e)}

    def sign(self, claims: dict[str, Any]) -> str:
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": self.kid})


def create_app(public_url: str | None = None, *, allow_http_cimd: bool = True,
               org_secret: str = "org-secret",
               org_redirects: list[str] | None = None, key_pem: str | None = None) -> Starlette:
    keys = Keys(key_pem)
    org_redirects = org_redirects or ["http://127.0.0.1:8765/callback", "http://localhost:5173/oauth/callback"]
    # Static clients. DCR adds more at runtime.
    clients: dict[str, dict[str, Any]] = {
        "org-app": {"secret": org_secret, "redirect_uris": org_redirects, "auth": ["client_secret_basic", "client_secret_post"]},
        "org-public": {"secret": None, "redirect_uris": org_redirects, "auth": ["none"]},
    }
    codes: dict[str, dict[str, Any]] = {}
    refresh: dict[str, dict[str, Any]] = {}
    log: list[dict[str, Any]] = []  # token requests, for tests (secrets redacted)

    def base(request: Request) -> str:
        return (public_url or str(request.base_url)).rstrip("/")

    # ------------------------------------------------------------- dev IdP

    async def oidc_config(request: Request):
        b = base(request) + "/idp"
        return JSONResponse({"issuer": b, "jwks_uri": f"{b}/jwks", "token_endpoint": f"{b}/dev-token",
                             "authorization_endpoint": f"{b}/authorize", "response_types_supported": ["code"],
                             "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]})

    async def jwks(_: Request):
        return JSONResponse({"keys": [keys.jwk]})

    async def dev_token(request: Request):
        q = dict(request.query_params)
        if request.method == "POST":
            ctype = request.headers.get("content-type", "")
            q.update(await request.json() if "json" in ctype else dict(await request.form()))
        sub = q.get("sub") or "alice"
        groups = q.get("groups", "")
        groups_list = groups if isinstance(groups, list) else [g for g in str(groups).split(",") if g]
        now = int(time.time())
        claims = {"iss": base(request) + "/idp", "sub": sub, "groups": groups_list, "iat": now,
                  "exp": now + int(q.get("ttl", 3600)), "aud": q.get("aud", "mcp-gateway")}
        if q.get("nonce"):  # lets tests mint an ID-token-shaped JWT
            claims["nonce"] = q["nonce"]
        return JSONResponse({"access_token": keys.sign(claims), "token_type": "Bearer", "expires_in": 3600})

    # ------------------------------------------------------------- authorization servers

    def as_meta(request: Request, name: str) -> dict[str, Any]:
        iss = f"{base(request)}/as/{name}"
        doc = {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/authorize",
            "token_endpoint": f"{iss}/token",
            "registration_endpoint": f"{iss}/register",
            "jwks_uri": f"{iss}/jwks",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": True,
            "scopes_supported": SCOPES,
        }
        if name == "nopkce":
            doc.pop("code_challenge_methods_supported")
        return doc

    async def as_metadata(request: Request):
        name = request.path_params["name"]
        if name not in ("main", "nopkce"):
            return JSONResponse({"error": "not_found"}, 404)
        return JSONResponse(as_meta(request, name))

    async def register(request: Request):
        body = await request.json()
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris:
            return JSONResponse({"error": "invalid_redirect_uri"}, 400)
        if body.get("application_type") not in ("native", "web"):
            # Required of MCP clients since 2026-07-28 (SEP-837).
            return JSONResponse({"error": "invalid_client_metadata",
                                 "error_description": "application_type must be native or web"}, 400)
        cid = "dcr-" + secrets.token_hex(8)
        clients[cid] = {"secret": None, "redirect_uris": uris, "auth": ["none"]}
        return JSONResponse({"client_id": cid, "redirect_uris": uris, "token_endpoint_auth_method": "none",
                             "application_type": body["application_type"],
                             "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}, 201)

    async def client_for(client_id: str) -> dict[str, Any] | None:
        if client_id in clients:
            return clients[client_id]
        if client_id.startswith("https://") or (allow_http_cimd and client_id.startswith("http://")):
            try:
                async with httpx.AsyncClient(timeout=5) as c:
                    r = await c.get(client_id)
                doc = r.json()
            except (httpx.HTTPError, ValueError):
                return None
            if doc.get("client_id") != client_id:
                return None  # CIMD: the document must name itself
            return {"secret": None, "redirect_uris": doc.get("redirect_uris", []), "auth": ["none"], "cimd": True}
        return None

    async def authorize(request: Request):
        q = request.query_params
        client = await client_for(q.get("client_id", ""))
        if client is None:
            return JSONResponse({"error": "invalid_client"}, 400)
        redirect = q.get("redirect_uri", "")
        if redirect not in client["redirect_uris"] and not _loopback_any_port(redirect, client["redirect_uris"]):
            return JSONResponse({"error": "invalid_redirect_uri", "redirect_uri": redirect}, 400)
        if q.get("response_type") != "code":
            return _redirect_error(redirect, "unsupported_response_type", q.get("state"))
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return _redirect_error(redirect, "invalid_request", q.get("state"), "PKCE S256 is required")
        code = secrets.token_urlsafe(24)
        codes[code] = {"client_id": q["client_id"], "redirect_uri": redirect, "challenge": q["code_challenge"],
                       "scope": q.get("scope", ""), "resource": q.get("resource"), "sub": q.get("login_hint") or "alice",
                       "as": request.path_params["name"], "exp": time.time() + 120}
        params = {"code": code}
        if q.get("state"):
            params["state"] = q["state"]
        params["iss"] = f"{base(request)}/as/{request.path_params['name']}"
        return RedirectResponse(redirect + ("&" if "?" in redirect else "?") + urlencode(params), status_code=302)

    def client_auth(request: Request, form: dict[str, str]) -> tuple[str | None, str | None, str]:
        header = request.headers.get("authorization", "")
        if header.lower().startswith("basic "):
            from urllib.parse import unquote

            cid, _, sec = base64.b64decode(header[6:]).decode().partition(":")
            return unquote(cid), unquote(sec), "client_secret_basic"
        if form.get("client_secret"):
            return form.get("client_id"), form["client_secret"], "client_secret_post"
        return form.get("client_id"), None, "none"

    async def token(request: Request):
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        cid, sec, method = client_auth(request, form)
        log.append({"as": request.path_params["name"], "grant_type": form.get("grant_type"), "client_id": cid,
                    "auth_method": method, "resource": form.get("resource"), "has_verifier": "code_verifier" in form})
        client = await client_for(cid or "")
        if client is None:
            return JSONResponse({"error": "invalid_client"}, 401)
        if client["secret"] is not None:
            if sec != client["secret"]:
                return JSONResponse({"error": "invalid_client", "error_description": "client secret required"}, 401)
        elif sec is not None:
            return JSONResponse({"error": "invalid_client", "error_description": "public client sent a secret"}, 401)
        gt = form.get("grant_type")
        if gt == "authorization_code":
            data = codes.pop(form.get("code", ""), None)
            if not data or data["exp"] < time.time() or data["client_id"] != cid:
                return JSONResponse({"error": "invalid_grant"}, 400)
            if form.get("redirect_uri") != data["redirect_uri"]:
                return JSONResponse({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}, 400)
            verifier = form.get("code_verifier", "")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if challenge != data["challenge"]:
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, 400)
            return JSONResponse(issue(request, data, form.get("resource") or data["resource"]),
                                headers={"Cache-Control": "no-store"})
        if gt == "refresh_token":
            data = refresh.pop(form.get("refresh_token", ""), None)
            if not data or data["client_id"] != cid:
                return JSONResponse({"error": "invalid_grant"}, 400)
            return JSONResponse(issue(request, data, form.get("resource") or data["resource"]),
                                headers={"Cache-Control": "no-store"})
        return JSONResponse({"error": "unsupported_grant_type"}, 400)

    def issue(request: Request, data: dict[str, Any], resource: str | None) -> dict[str, Any]:
        now = int(time.time())
        iss = f"{base(request)}/as/{data['as']}"
        claims = {"iss": iss, "sub": data["sub"], "aud": resource or "unknown", "scope": data["scope"],
                  "client_id": data["client_id"], "iat": now, "exp": now + 600}
        out = {"access_token": keys.sign(claims), "token_type": "Bearer", "expires_in": 600, "scope": data["scope"]}
        rt = secrets.token_urlsafe(24)
        refresh[rt] = {**data, "resource": resource}
        out["refresh_token"] = rt
        return out

    async def token_log(_: Request):
        return JSONResponse(log)

    return Starlette(routes=[
        Route("/healthz", lambda r: JSONResponse({"ok": True})),
        Route("/idp/.well-known/openid-configuration", oidc_config),
        Route("/.well-known/openid-configuration/idp", oidc_config),
        Route("/idp/jwks", jwks),
        Route("/idp/dev-token", dev_token, methods=["GET", "POST"]),
        Route("/.well-known/oauth-authorization-server/as/{name}", as_metadata),
        Route("/as/{name}/jwks", jwks),
        Route("/as/{name}/register", register, methods=["POST"]),
        Route("/as/{name}/authorize", authorize),
        Route("/as/{name}/token", token, methods=["POST"]),
        Route("/_inspect/token-requests", token_log),
    ])


def _loopback_any_port(uri: str, registered: list[str]) -> bool:
    """RFC 8252 §7.3: loopback redirects may use any port."""
    from urllib.parse import urlsplit

    p = urlsplit(uri)
    if p.scheme != "http" or p.hostname not in ("127.0.0.1", "::1"):
        return False
    for r in registered:
        rp = urlsplit(r)
        if rp.scheme == "http" and rp.hostname == p.hostname and rp.path == p.path:
            return True
    return False


def _redirect_error(redirect: str, error: str, state: str | None, desc: str | None = None) -> Response:
    params = {"error": error}
    if desc:
        params["error_description"] = desc
    if state:
        params["state"] = state
    return RedirectResponse(redirect + ("&" if "?" in redirect else "?") + urlencode(params), status_code=302)


def run() -> None:
    import uvicorn

    app = create_app(os.environ.get("MOCK_OAUTH_PUBLIC_URL"), key_pem=os.environ.get("MOCK_OAUTH_KEY_PEM"),
                     org_secret=os.environ.get("MOCK_OAUTH_ORG_SECRET", "org-secret"))
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9000")))


if __name__ == "__main__":
    run()
