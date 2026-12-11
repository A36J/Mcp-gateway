"""Inbound auth (client -> gateway).

`Authenticator` is the pluggable seam. The one implementation validates a
bearer JWT against an issuer's JWKS and maps configurable claims to a user
id, groups and admin rights.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import anyio
import httpx2 as httpx
import jwt
from starlette.requests import Request


@dataclass(frozen=True)
class Principal:
    user_id: str
    groups: frozenset[str]
    is_admin: bool
    claims: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)


class AuthError(Exception):
    def __init__(self, message: str, *, error: str = "invalid_token"):
        super().__init__(message)
        self.message = message
        self.error = error


class Authenticator(Protocol):
    async def authenticate(self, request: Request) -> Principal: ...


def bearer_token(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthError("missing bearer token", error="invalid_request")
    return token.strip()


class JWTAuthenticator:
    ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "EdDSA"]

    def __init__(
        self,
        *,
        issuer: str,
        jwks_url: str = "",
        audience: str = "",
        user_claim: str = "sub",
        groups_claim: str = "groups",
        admin_group: str = "mcp-admins",
        http: httpx.AsyncClient | None = None,
        jwks_ttl: float = 300.0,
    ):
        self.issuer = issuer
        self._jwks_url = jwks_url
        self.audience = audience
        self.user_claim = user_claim
        self.groups_claim = groups_claim
        self.admin_group = admin_group
        self._http = http or httpx.AsyncClient(timeout=10)
        self._ttl = jwks_ttl
        self._keys: dict[str, Any] = {}
        self._fetched_at = 0.0
        self._lock = anyio.Lock()

    async def _jwks_uri(self) -> str:
        if not self._jwks_url:
            r = await self._http.get(self.issuer.rstrip("/") + "/.well-known/openid-configuration")
            r.raise_for_status()
            self._jwks_url = r.json()["jwks_uri"]
        return self._jwks_url

    async def _refresh(self, force: bool = False) -> None:
        async with self._lock:
            # A forced refresh (unknown kid) is rate limited to one per 10 s.
            age = time.monotonic() - self._fetched_at
            if self._keys and (age < 10 or (not force and age < self._ttl)):
                return
            r = await self._http.get(await self._jwks_uri())
            r.raise_for_status()
            keyset = jwt.PyJWKSet.from_dict(r.json())
            self._keys = {k.key_id or "": k for k in keyset.keys}
            self._fetched_at = time.monotonic()

    async def _key_for(self, token: str):
        try:
            kid = jwt.get_unverified_header(token).get("kid") or ""
        except jwt.PyJWTError as e:
            raise AuthError(f"malformed token: {e}") from e
        try:
            await self._refresh()
            if kid not in self._keys:
                await self._refresh(force=True)
        except (httpx.HTTPError, KeyError, ValueError, jwt.PyJWTError) as e:
            raise AuthError(f"cannot load issuer keys: {e}", error="temporarily_unavailable") from e
        key = self._keys.get(kid) or (self._keys.get("") if len(self._keys) == 1 else None)
        if key is None:
            raise AuthError("unknown signing key")
        return key

    async def verify(self, token: str) -> Principal:
        if not self.audience:
            raise AuthError("no audience configured", error="temporarily_unavailable")
        key = await self._key_for(token)
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=self.ALGORITHMS,
                issuer=self.issuer,
                audience=self.audience,
                options={"verify_aud": True, "require": ["exp", "iss", "aud"]},
                leeway=30,
            )
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {e}") from e
        # An ID token proves a sign-in to some client; it is not an access token
        # for this gateway (OIDC Core §2; RFC 9068 access tokens carry none of these).
        if any(k in claims for k in ("nonce", "at_hash", "c_hash")) or claims.get("token_use") == "id":
            raise AuthError("ID tokens are not accepted; send an access token")
        user = claims.get(self.user_claim)
        if not isinstance(user, str) or not user:
            raise AuthError(f"token has no {self.user_claim!r} claim")
        raw_groups = claims.get(self.groups_claim) or []
        if isinstance(raw_groups, str):
            raw_groups = raw_groups.split()
        groups = frozenset(g for g in raw_groups if isinstance(g, str))
        return Principal(user_id=user, groups=groups, is_admin=self.admin_group in groups, claims=claims)

    async def authenticate(self, request: Request) -> Principal:
        return await self.verify(bearer_token(request))
