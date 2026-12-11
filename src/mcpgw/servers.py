"""Servers: rows the admin creates from the catalog or by hand.

A server row holds the resolved upstream URL, the inputs, the auth method
and a typed `auth_config`, the sign-in host pin, group grants and the tool
allow-list. The confidential client secret lives in its own encrypted column
and is never returned by any API.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import asyncpg
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator
from publicsuffixlist import PublicSuffixList

from .catalog.models import (
    FORBIDDEN_UPSTREAM_HEADERS,
    ApiKey,
    CatalogEntry,
    InputError,
    KeyField,
    TokenAuthMethod,
    parse_entry,
    resolve_inputs,
)
from .crypto import Sealer

_psl = PublicSuffixList()
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_SCOPE = re.compile(r"^[\x21\x23-\x5B\x5D-\x7E]+$")  # RFC 6749 scope-token


MAX_KNOWN_TOOLS = 500


class ServerError(Exception):
    def __init__(self, status: int, code: str, message: str, **extra: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra


# ---------------------------------------------------------------------------
# auth_config: one typed shape per method
# ---------------------------------------------------------------------------


class _Cfg(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _check_scopes(v: list[str]) -> list[str]:
    for s in v:
        if not _SCOPE.match(s):
            raise ValueError(f"invalid scope {s!r}")
    return v


class _Scoped(_Cfg):
    # Non-empty: ask for exactly these. Empty: use the upstream's scopes_supported.
    scopes: list[str] = []
    # True once the admin edited scopes; then catalog updates leave them alone.
    scopes_overridden: bool = False
    _v = field_validator("scopes")(classmethod(lambda cls, v: _check_scopes(v)))


class NoneConfig(_Cfg):
    method: Literal["none"] = "none"


class CimdConfig(_Scoped):
    method: Literal["oauth_cimd"] = "oauth_cimd"


class DcrConfig(_Scoped):
    method: Literal["oauth_dcr"] = "oauth_dcr"


def check_redirect_uri(uri: str) -> str:
    """https anywhere; http only on loopback (RFC 8252 §7.3); or a private-use
    scheme in reverse-DNS form (RFC 8252 §7.1). Kept exactly as entered."""
    p = urlsplit(uri)
    if p.fragment:
        raise ValueError("redirect_uri must not have a fragment")
    if p.scheme == "https" and p.hostname:
        return uri
    if p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost", "::1"):
        return uri
    if p.scheme and "." in p.scheme and p.scheme not in ("http", "https") and re.match(r"^[a-z][a-z0-9.+-]*$", p.scheme):
        return uri
    raise ValueError("redirect_uri must be https, http on loopback, or a reverse-DNS private-use scheme")


class OrgAppConfig(_Scoped):
    method: Literal["oauth_org_app"] = "oauth_org_app"
    client: Literal["public", "confidential"]
    client_id: str = Field(min_length=1, max_length=512)
    redirect_uri: str
    token_endpoint_auth_method: TokenAuthMethod | None = None
    help: str | None = None

    _r = field_validator("redirect_uri")(classmethod(lambda cls, v: check_redirect_uri(v)))


class ApiKeyConfig(_Cfg):
    method: Literal["api_key"] = "api_key"
    header: str = "Authorization"
    scheme: str | None = "Bearer"
    fields: list[KeyField] = Field(default_factory=lambda: [KeyField(key="token", label="API key", secret=True)])
    help: str | None = None
    prerequisites: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "ApiKeyConfig":
        # Reuse the catalog's rules for header, scheme and fields.
        ApiKey(method="api_key", header=self.header, scheme=self.scheme, fields=self.fields)
        return self


AuthConfig = Annotated[NoneConfig | CimdConfig | DcrConfig | OrgAppConfig | ApiKeyConfig, Field(discriminator="method")]
_auth_adapter: TypeAdapter[AuthConfig] = TypeAdapter(AuthConfig)


def parse_auth_config(data: dict[str, Any]) -> AuthConfig:
    return _auth_adapter.validate_python(data)


def upstream_header(cfg: AuthConfig) -> str | None:
    if isinstance(cfg, NoneConfig):
        return None
    if isinstance(cfg, ApiKeyConfig):
        return cfg.header
    return "Authorization"


def credential_binding(row: Any) -> str:
    """Fingerprint of everything an upstream credential was obtained for.

    It changes when the URL, auth method, upstream header, scopes, client id,
    OAuth endpoints or pinned sign-in host change. Clients send it back with
    their credential, and the gateway refuses to forward a credential obtained
    for an earlier configuration, for example to a server whose URL now points
    at a different host.
    """
    cfg = dict(row["auth_config"] or {})
    cfg.pop("help", None)
    cfg.pop("prerequisites", None)
    cfg.pop("scopes_overridden", None)
    material = {"id": str(row["id"]), "url": row["url"], "method": row["auth_method"], "auth": cfg,
                "oauth": row["oauth_endpoints"], "pin": row["sign_in_host"]}
    return hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()[:32]


# ---------------------------------------------------------------------------
# API inputs
# ---------------------------------------------------------------------------


class AuthChoice(BaseModel):
    """What the admin picks in the auth dropdown, plus the method's fields."""

    model_config = ConfigDict(extra="forbid")
    method: Literal["none", "oauth_cimd", "oauth_dcr", "oauth_org_app", "api_key"]
    scopes: list[str] | None = None  # None: keep the entry's
    client: Literal["public", "confidential"] | None = None
    client_id: str | None = None
    client_secret: str | None = None  # write-only
    redirect_uri: str | None = None
    token_endpoint_auth_method: TokenAuthMethod | None = None
    header: str | None = None
    scheme: str | None = None
    fields: list[KeyField] | None = None


class CreateFromCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")
    entry_id: str
    slug: str | None = None
    title: str | None = None
    inputs: dict[str, str] = {}
    auth: AuthChoice
    grants: list[str] = []
    allowed_tools: list[str] = []
    trusted_annotations: bool = False


class CreateManual(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    slug: str
    title: str
    description: str = ""
    auth: AuthChoice
    # From Detect; recorded as the pin. Null leaves the pin pending until an
    # admin confirms the host discovery saw (no trust on first use).
    sign_in_host: str | None = None
    grants: list[str] = []
    allowed_tools: list[str] = []
    trusted_annotations: bool = False


class UpdateServer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = None
    description: str | None = None
    auth: AuthChoice | None = None
    # Only with a switch to an OAuth method: the sign-in host to pin, either
    # given (from an earlier Detect) or found by running Detect now.
    sign_in_host: str | None = None
    detect: bool = False
    # The admin vouches for the server's tool annotations (review D).
    trusted_annotations: bool | None = None
    grants: list[str] | None = None
    allowed_tools: list[str] | None = None


class ApplyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    inputs: dict[str, str] | None = None  # values for inputs the new version adds
    auth: AuthChoice | None = None  # required when the server's method was dropped


# ---------------------------------------------------------------------------
# Building auth configs
# ---------------------------------------------------------------------------


def _entry_option(entry: CatalogEntry | None, method: str):
    if entry is None:
        return None
    return next((a for a in entry.recipe.auth if a.method == method), None)


def build_auth_config(choice: AuthChoice, entry: CatalogEntry | None, previous: AuthConfig | None = None) -> AuthConfig:
    """Combine the admin's choice with the entry's curated option."""
    opt = _entry_option(entry, choice.method)
    if entry is not None and opt is None:
        raise ServerError(422, "auth_method_not_offered",
                          f"entry {entry.id!r} does not offer {choice.method!r}; offered: {[a.method for a in entry.recipe.auth]}")
    prev = previous if previous is not None and previous.method == choice.method else None
    try:
        if choice.method == "none":
            return NoneConfig()
        if choice.method in ("oauth_cimd", "oauth_dcr", "oauth_org_app"):
            entry_scopes = list(getattr(opt, "scopes", []) or [])
            if choice.scopes is not None and (opt is None or choice.scopes != entry_scopes):
                scopes, overridden = choice.scopes, True
            elif prev is not None and prev.scopes_overridden and choice.scopes is None:
                scopes, overridden = prev.scopes, True
            else:
                scopes, overridden = (entry_scopes if opt is not None else (choice.scopes or [])), False
            if choice.method == "oauth_cimd":
                return CimdConfig(scopes=scopes, scopes_overridden=overridden)
            if choice.method == "oauth_dcr":
                return DcrConfig(scopes=scopes, scopes_overridden=overridden)
            client = getattr(opt, "client", None) or choice.client or (prev.client if prev else None)
            if opt is not None and choice.client and choice.client != opt.client:
                raise ServerError(422, "client_type_fixed", f"this entry requires a {opt.client} client")
            return OrgAppConfig(
                scopes=scopes, scopes_overridden=overridden, client=client or "confidential",
                client_id=choice.client_id or (prev.client_id if prev else ""),
                redirect_uri=choice.redirect_uri or (prev.redirect_uri if prev else ""),
                token_endpoint_auth_method=choice.token_endpoint_auth_method
                or getattr(opt, "token_endpoint_auth_method", None)
                or (prev.token_endpoint_auth_method if prev else None),
                help=getattr(opt, "help", None),
            )
        if choice.method == "api_key":
            if opt is not None:  # curated: header, scheme and fields come from the entry
                return ApiKeyConfig(header=opt.header, scheme=opt.scheme, fields=list(opt.fields),
                                    help=opt.help, prerequisites=opt.prerequisites)
            base = prev or ApiKeyConfig()
            return ApiKeyConfig(
                header=choice.header or base.header,
                scheme=choice.scheme if choice.scheme is not None or choice.header else base.scheme,
                fields=choice.fields or base.fields,
            )
    except ValueError as e:
        raise ServerError(422, "invalid_auth_config", str(e)) from None
    raise ServerError(422, "invalid_auth_config", f"unknown method {choice.method}")


# ---------------------------------------------------------------------------
# Sign-in host pin
# ---------------------------------------------------------------------------


# Identity providers that give every customer a subdomain of one domain: two
# tenants share a registrable domain but not an owner, so "same domain" must
# not mean "same provider" there. (Review W4.)
MULTI_TENANT_DOMAINS = frozenset({
    "okta.com", "oktapreview.com", "okta-emea.com", "auth0.com", "onelogin.com", "salesforce.com", "force.com",
    "microsoftonline.com", "b2clogin.com", "ciamlogin.com", "amazoncognito.com", "pingone.com", "pingidentity.com",
    "fusionauth.io", "clerk.accounts.dev", "kinde.com", "workos.com", "stytch.com", "descope.com",
})


def _ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def normalize_host(host: str) -> str:
    """Lower-case, no trailing dot; an IP literal in its canonical form."""
    host = host.lower().rstrip(".")
    ip = _ip(host)
    return str(ip) if ip is not None else host


def same_host(a: str, b: str) -> bool:
    return normalize_host(a) == normalize_host(b)


def registrable_domain(host: str) -> str:
    """The PSL registrable domain; an IP literal is its own (normalised) domain."""
    host = normalize_host(host)
    if _ip(host) is not None:
        return host
    return _psl.privatesuffix(host) or host


def sign_in_differs(mcp_url: str, sign_in_host: str | None) -> bool:
    """True when users sign in on a different registrable domain than the MCP
    server's (e.g. GitHub's MCP server on githubcopilot.com, sign-in on
    github.com). Not wrong in itself, but worth showing to the admin."""
    if not sign_in_host:
        return False
    mcp_host = (urlsplit(mcp_url).hostname or "").lower()
    return registrable_domain(mcp_host) != registrable_domain(sign_in_host)


def compare_pin(expected: str | None, seen: str) -> str:
    """'pending' | 'same_host' | 'same_domain' | 'mismatch'."""
    if not expected:
        return "pending"
    if same_host(expected, seen):
        return "same_host"
    if _ip(normalize_host(expected)) is not None or _ip(normalize_host(seen)) is not None:
        return "mismatch"  # an IP is only ever equal to itself
    if registrable_domain(expected) in MULTI_TENANT_DOMAINS:
        return "mismatch"
    if registrable_domain(expected) == registrable_domain(seen):
        return "same_domain"
    return "mismatch"


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
OAUTH_METHODS = frozenset({"oauth_cimd", "oauth_dcr", "oauth_org_app"})


def etag_of(row: Any) -> str:
    """Strong ETag of a server's configuration: its updated_at in microseconds.
    Every admin write bumps updated_at; discovery and tool listing do not."""
    return f'"{(row["updated_at"] - _EPOCH) // timedelta(microseconds=1)}"'


def precondition(row: Any, if_match: str | None) -> datetime:
    """RFC 9110 If-Match for admin edits (review C). Missing: 428, so a client
    cannot skip the check by accident. No match: 412. Returns the updated_at the
    write must still find, so the check and the write are one statement."""
    if not if_match or not if_match.strip():
        raise ServerError(428, "precondition_required",
                          "send If-Match with the server's ETag (GET the server first)")
    tags = [t.strip() for t in if_match.split(",")]
    if "*" in tags or etag_of(row) in tags:
        return row["updated_at"]
    raise ServerError(412, "precondition_failed",
                      "the server changed since you read it; reload and try again", etag=etag_of(row))


def _stale() -> ServerError:
    return ServerError(412, "precondition_failed", "the server changed since you read it; reload and try again")


def _kept_secret(row: Any, prev: AuthConfig, cfg: AuthConfig) -> str | None:
    """The stored client secret survives an edit only when it is still for the
    same client: same method and same client_id (review C)."""
    if prev.method != cfg.method:
        return None
    if getattr(prev, "client_id", None) != getattr(cfg, "client_id", None):
        return None
    return row["client_secret_enc"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def public_view(row: asyncpg.Record | dict, entry_row: asyncpg.Record | None = None) -> dict[str, Any]:
    """Server as the admin API returns it. Never includes the client secret."""
    r = dict(row)
    source = "manual" if r["catalog_entry_id"] is None else ("detached" if r["detached_at"] else "catalog")
    out = {
        "id": str(r["id"]),
        "etag": etag_of(r),
        "trusted_annotations": bool(r.get("trusted_annotations", False)),
        "slug": r["slug"],
        "title": r["title"],
        "description": r["description"],
        "source": source,
        "catalog_entry_id": r["catalog_entry_id"],
        "catalog_version": r["catalog_version"],
        "detached_at": r["detached_at"],
        "url": r["url"],
        "inputs": r["inputs"],
        "auth_method": r["auth_method"],
        "auth_config": r["auth_config"],
        "client_secret_set": r["client_secret_enc"] is not None,
        "oauth_endpoints": r["oauth_endpoints"],
        "sign_in": {
            "expected_host": r["sign_in_host"],
            "status": r["sign_in_status"],
            "last_seen_host": r["sign_in_last_seen"],
            "checked_at": r["sign_in_checked_at"],
            "token_hosts": list(r.get("sign_in_token_hosts") or []),
            "differs_from_mcp_host": sign_in_differs(r["url"], r["sign_in_host"] or r["sign_in_last_seen"]),
        },
        "grants": list(r["grants"]),
        "allowed_tools": list(r["allowed_tools"]),
        "known_tools": r["known_tools"],
        "created_by": r["created_by"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "update_available": False,
        "available_version": None,
    }
    if entry_row is not None and source == "catalog":
        out["update_available"] = update_available(r, entry_row)
        out["available_version"] = entry_row["version"] if out["update_available"] else None
    return out


def _semver_key(v: str) -> tuple:
    core, _, pre = v.split("+")[0].partition("-")
    nums = tuple(int(x) for x in core.split("."))
    # A release sorts after its pre-releases.
    pre_key = (1,) if not pre else (0, *[(0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")])
    return nums + pre_key  # type: ignore[return-value]


def update_available(server: dict, entry_row: asyncpg.Record) -> bool:
    if entry_row["removed_at"] is not None or server["catalog_version"] is None:
        return False
    try:
        newer = _semver_key(entry_row["version"]) > _semver_key(server["catalog_version"])
    except ValueError:
        newer = entry_row["version"] != server["catalog_version"]
    # Same version but different content (a curator forgot to bump) still counts.
    return newer or (entry_row["version"] == server["catalog_version"] and entry_row["sha256"] != server["catalog_sha256"])


class ServerService:
    def __init__(self, pool: asyncpg.Pool, secrets: Sealer | None):
        self.pool = pool
        self.secrets = secrets

    # -- reads -----------------------------------------------------------

    async def get_row(self, server_id: str) -> asyncpg.Record:
        try:
            sid = uuid.UUID(server_id)
        except ValueError:
            raise ServerError(404, "server_not_found", "no such server") from None
        row = await self.pool.fetchrow("SELECT * FROM servers WHERE id=$1", sid)
        if row is None:
            raise ServerError(404, "server_not_found", "no such server")
        return row

    async def get_view(self, server_id: str) -> dict[str, Any]:
        row = await self.get_row(server_id)
        entry = await self._entry_row(row["catalog_entry_id"]) if row["catalog_entry_id"] else None
        return public_view(row, entry)

    async def list_views(self) -> list[dict[str, Any]]:
        rows = await self.pool.fetch("SELECT * FROM servers ORDER BY title")
        entries = {e["id"]: e for e in await self.pool.fetch("SELECT * FROM catalog_entries")}
        return [public_view(r, entries.get(r["catalog_entry_id"])) for r in rows]

    async def _entry_row(self, entry_id: str) -> asyncpg.Record | None:
        return await self.pool.fetchrow("SELECT * FROM catalog_entries WHERE id=$1", entry_id)

    async def entry(self, entry_id: str, *, allow_removed: bool = False) -> tuple[CatalogEntry, asyncpg.Record]:
        row = await self._entry_row(entry_id)
        if row is None or (row["removed_at"] is not None and not allow_removed):
            raise ServerError(404, "entry_not_found", f"no catalog entry {entry_id!r}")
        return parse_entry(row["document"]), row

    def decrypt_secret(self, row: asyncpg.Record) -> str | None:
        if row["client_secret_enc"] is None or self.secrets is None:
            return None
        return self.secrets.open_text(row["client_secret_enc"])

    # -- writes ----------------------------------------------------------

    def _secret_for(self, cfg: AuthConfig, choice: AuthChoice, existing: str | None) -> str | None:
        if not isinstance(cfg, OrgAppConfig) or cfg.client != "confidential":
            if choice.client_secret:
                raise ServerError(422, "secret_not_allowed", "a client secret is only stored for confidential org apps")
            return None
        if choice.client_secret:
            if self.secrets is None:
                raise ServerError(500, "secret_key_missing", "MCPGW_SECRET_KEY is not configured")
            return self.secrets.seal_text(choice.client_secret)
        if existing:
            return existing
        raise ServerError(422, "client_secret_required", "a confidential org app needs its client secret")

    @staticmethod
    def _check_lists(grants: list[str], tools: list[str]) -> None:
        for g in grants:
            if not g or len(g) > 256:
                raise ServerError(422, "invalid_grant", f"invalid group {g!r}")
        for t in tools:
            if not t or len(t) > 256:
                raise ServerError(422, "invalid_tool", f"invalid tool name {t!r}")

    async def create_from_catalog(self, body: CreateFromCatalog, user: str, policy) -> dict[str, Any]:
        entry, erow = await self.entry(body.entry_id)
        try:
            url, sign_in_host, inputs = resolve_inputs(entry, body.inputs)
        except InputError as e:
            raise ServerError(422, "invalid_inputs", str(e)) from None
        await _check_url(policy, url)
        cfg = build_auth_config(body.auth, entry)
        secret = self._secret_for(cfg, body.auth, None)
        slug = body.slug or entry.id
        self._check_slug(slug)
        self._check_lists(body.grants, body.allowed_tools)
        sid = uuid.uuid4()
        try:
            await self.pool.execute(
                """INSERT INTO servers (id, slug, title, description, catalog_entry_id, catalog_version, catalog_sha256,
                     catalog_document, url, inputs, auth_method, auth_config, client_secret_enc, oauth_endpoints,
                     sign_in_host, sign_in_status, grants, allowed_tools, created_by, trusted_annotations)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'pending',$16,$17,$18,$19)""",
                sid, slug, body.title or entry.title or entry.name, entry.description, entry.id, entry.version,
                erow["sha256"], erow["document"], url, inputs, cfg.method, cfg.model_dump(), secret,
                entry.recipe.oauth.model_dump() if entry.recipe.oauth else None, sign_in_host,
                sorted(set(body.grants)), sorted(set(body.allowed_tools)), user, body.trusted_annotations)
        except asyncpg.UniqueViolationError:
            raise ServerError(409, "slug_taken", f"slug {slug!r} is already used") from None
        return await self.get_view(str(sid))

    async def create_manual(self, body: CreateManual, user: str, policy) -> dict[str, Any]:
        await _check_url(policy, body.url)
        cfg = build_auth_config(body.auth, None)
        secret = self._secret_for(cfg, body.auth, None)
        self._check_slug(body.slug)
        self._check_lists(body.grants, body.allowed_tools)
        sid = uuid.uuid4()
        try:
            await self.pool.execute(
                """INSERT INTO servers (id, slug, title, description, url, auth_method, auth_config, client_secret_enc,
                     sign_in_host, sign_in_status, grants, allowed_tools, created_by, trusted_annotations)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)""",
                sid, body.slug, body.title, body.description, body.url, cfg.method, cfg.model_dump(), secret,
                body.sign_in_host.lower() if body.sign_in_host else None,
                "ok" if body.sign_in_host else "pending",
                sorted(set(body.grants)), sorted(set(body.allowed_tools)), user, body.trusted_annotations)
        except asyncpg.UniqueViolationError:
            raise ServerError(409, "slug_taken", f"slug {body.slug!r} is already used") from None
        return await self.get_view(str(sid))

    @staticmethod
    def _check_slug(slug: str) -> None:
        if not _SLUG.match(slug):
            raise ServerError(422, "invalid_slug", "slug must match ^[a-z0-9][a-z0-9-]{0,62}$")

    async def update(self, server_id: str, body: UpdateServer, expected: datetime) -> dict[str, Any]:
        row = await self.get_row(server_id)
        sets: dict[str, Any] = {}
        if body.title is not None:
            sets["title"] = body.title
        if body.description is not None:
            sets["description"] = body.description
        if body.grants is not None:
            self._check_lists(body.grants, [])
            sets["grants"] = sorted(set(body.grants))
        if body.allowed_tools is not None:
            self._check_lists([], body.allowed_tools)
            sets["allowed_tools"] = sorted(set(body.allowed_tools))
        if body.trusted_annotations is not None:
            sets["trusted_annotations"] = body.trusted_annotations
        if body.auth is not None:
            entry = None
            if row["catalog_entry_id"] and row["catalog_document"]:
                entry = parse_entry(row["catalog_document"])  # the version this server is on
            prev = parse_auth_config(row["auth_config"])
            cfg = build_auth_config(body.auth, entry, prev)
            sets["client_secret_enc"] = self._secret_for(cfg, body.auth, _kept_secret(row, prev, cfg))
            sets["auth_method"] = cfg.method
            sets["auth_config"] = cfg.model_dump()
            # Switching to OAuth: the sign-in host must be pinned in the same
            # request, so there is never an OAuth server whose users are sent
            # to a host nobody checked (review C, W2).
            if cfg.method in OAUTH_METHODS and prev.method not in OAUTH_METHODS:
                if body.sign_in_host:
                    sets.update(sign_in_host=normalize_host(body.sign_in_host), sign_in_status="ok",
                                sign_in_last_seen=normalize_host(body.sign_in_host), sign_in_token_hosts=[])
                elif not (row["catalog_entry_id"] and row["sign_in_host"]):  # a catalog pin comes from the feed
                    raise ServerError(422, "sign_in_host_required",
                                      "switching to an OAuth method needs the sign-in host to pin: run Detect "
                                      "(\"detect\": true) or give \"sign_in_host\"")
        if body.sign_in_host and "sign_in_host" not in sets:
            raise ServerError(422, "sign_in_host_not_allowed",
                              "sign_in_host is only taken with a switch to an OAuth method; "
                              "use POST /sign-in/confirm to change a pin")
        if sets:
            sets["updated_at"] = _now()
            cols = ", ".join(f"{k}=${i + 3}" for i, k in enumerate(sets))
            done = await self.pool.execute(f"UPDATE servers SET {cols} WHERE id=$1 AND updated_at=$2",
                                           row["id"], expected, *sets.values())
            if done == "UPDATE 0":
                raise _stale()
        elif row["updated_at"] != expected:
            raise _stale()
        return await self.get_view(server_id)

    async def delete(self, server_id: str, expected: datetime) -> None:
        row = await self.get_row(server_id)
        if await self.pool.execute("DELETE FROM servers WHERE id=$1 AND updated_at=$2", row["id"], expected) == "DELETE 0":
            raise _stale()

    async def confirm_pin(self, server_id: str, host: str, token_hosts: list[str] | None,
                          expected: datetime) -> dict[str, Any]:
        row = await self.get_row(server_id)
        done = await self.pool.execute(
            "UPDATE servers SET sign_in_host=$2, sign_in_status='ok', sign_in_last_seen=$2,"
            " sign_in_token_hosts=$4, sign_in_checked_at=$3, updated_at=$3 WHERE id=$1 AND updated_at=$5",
            row["id"], normalize_host(host), _now(), sorted({normalize_host(h) for h in token_hosts or []}), expected)
        if done == "UPDATE 0":
            raise _stale()
        return await self.get_view(server_id)

    async def record_tools(self, server_id: uuid.UUID, tools: list[dict[str, Any]], known: list[dict]) -> None:
        """Remember tool names seen upstream, so admins can allow new ones.
        Bounded: at most MAX_KNOWN_TOOLS entries, names up to 128 characters (W14)."""
        names = {t["name"] for t in known}
        room = MAX_KNOWN_TOOLS - len(known)
        new = []
        for t in tools:
            if room <= 0:
                break
            if not (isinstance(t, dict) and isinstance(t.get("name"), str)) or t["name"] in names:
                continue
            if not 0 < len(t["name"]) <= 128:
                continue
            desc = t.get("description") if isinstance(t.get("description"), str) else ""
            new.append({"name": t["name"], "description": desc[:500], "first_seen": _now().isoformat()})
            names.add(t["name"])
            room -= 1
        if new:
            await self.pool.execute(
                "UPDATE servers SET known_tools = known_tools || $2::jsonb WHERE id=$1", server_id, new)

    # -- pin -----------------------------------------------------------------

    async def check_pin(self, row: asyncpg.Record, seen_host: str) -> dict[str, Any]:
        """Apply the pin table. Returns {status, expected_host, current_host, proceed}."""
        expected = row["sign_in_host"]
        outcome = compare_pin(expected, seen_host)
        now = _now()
        if outcome == "pending":
            # Discovery never sets a pin: only Detect at create time or an
            # admin's confirm does (no trust on first use). What was seen is
            # recorded so the admin can confirm it.
            await self.pool.execute("UPDATE servers SET sign_in_last_seen=$2, sign_in_checked_at=$3 WHERE id=$1",
                                    row["id"], seen_host, now)
            return {"status": "pending", "expected_host": None, "current_host": seen_host, "proceed": True}
        if outcome == "mismatch":
            await self.pool.execute(
                "UPDATE servers SET sign_in_status='mismatch', sign_in_last_seen=$2, sign_in_checked_at=$3 WHERE id=$1",
                row["id"], seen_host, now)
            return {"status": "mismatch", "expected_host": expected, "current_host": seen_host, "proceed": False}
        if row["sign_in_status"] == "mismatch":
            # The host came back, but only an admin clears a mismatch.
            return {"status": "mismatch", "expected_host": expected, "current_host": seen_host, "proceed": False}
        await self.pool.execute(
            "UPDATE servers SET sign_in_status='ok', sign_in_last_seen=$2, sign_in_checked_at=$3 WHERE id=$1",
            row["id"], seen_host, now)
        return {"status": "ok" if outcome == "same_host" else "ok_same_domain", "expected_host": expected,
                "current_host": seen_host, "proceed": True}

    # -- updates ---------------------------------------------------------------

    async def diff(self, server_id: str) -> dict[str, Any]:
        row = await self.get_row(server_id)
        if row["catalog_entry_id"] is None:
            raise ServerError(409, "manual_server", "manual servers have no catalog updates")
        new, erow = await self.entry(row["catalog_entry_id"], allow_removed=True)
        old = parse_entry(row["catalog_document"])
        return compute_diff(dict(row), old, new, erow)

    async def apply_update(self, server_id: str, body: ApplyUpdate, policy, expected: datetime) -> dict[str, Any]:
        row = await self.get_row(server_id)
        d = await self.diff(server_id)
        if d["removed"]:
            raise ServerError(409, "entry_removed", "the catalog entry was removed; the server is detached")
        if not d["update_available"]:
            raise ServerError(409, "no_update", "the server is already on the current version")
        new, erow = await self.entry(row["catalog_entry_id"])
        # A catalog server's URL is fixed by the feed: only the inputs the new
        # version adds may be given here. Existing values cannot change; a wrong
        # one means deleting and re-creating the server (DESIGN.md §4.7).
        locked = sorted(set(body.inputs or {}) - set(d["new_inputs"]))
        if locked:
            raise ServerError(422, "input_locked",
                              f"inputs {locked} were set when the server was created and cannot change; "
                              f"only new inputs {d['new_inputs']} may be given",
                              new_inputs=d["new_inputs"])
        inputs = {k: v for k, v in row["inputs"].items() if k in new.remote.variables}
        inputs.update(body.inputs or {})
        try:
            url, sign_in_host, inputs = resolve_inputs(new, inputs)
        except InputError as e:
            raise ServerError(422, "invalid_inputs", str(e), needs_inputs=d["new_inputs"]) from None
        await _check_url(policy, url)
        prev = parse_auth_config(row["auth_config"])
        if body.auth is not None:
            choice = body.auth
        elif _entry_option(new, prev.method) is not None:
            choice = AuthChoice(method=prev.method)
        else:
            raise ServerError(422, "auth_method_removed",
                              f"the new version no longer offers {prev.method!r}; choose one of "
                              f"{[a.method for a in new.recipe.auth]}")
        cfg = build_auth_config(choice, new, prev)  # keeps client_id, redirect_uri, overridden scopes
        secret = self._secret_for(cfg, choice, _kept_secret(row, prev, cfg))
        host_changed = (sign_in_host or None) != (row["sign_in_host"] or None)
        old_entry = parse_entry(row["catalog_document"])
        # Keep a title the admin chose; follow the entry's otherwise.
        renamed = row["title"] != (old_entry.title or old_entry.name)
        title = row["title"] if renamed else (new.title or new.name)
        done = await self.pool.execute(
            """UPDATE servers SET catalog_version=$2, catalog_sha256=$3, catalog_document=$4, url=$5, inputs=$6,
                 auth_method=$7, auth_config=$8, client_secret_enc=$9, oauth_endpoints=$10, sign_in_host=$11,
                 sign_in_status = CASE WHEN $12 THEN 'pending' ELSE sign_in_status END,
                 title=$13, description=$14, updated_at=$15 WHERE id=$1 AND updated_at=$16""",
            row["id"], new.version, erow["sha256"], erow["document"], url, inputs, cfg.method, cfg.model_dump(), secret,
            new.recipe.oauth.model_dump() if new.recipe.oauth else None, sign_in_host, host_changed,
            title, new.description, _now(), expected)
        if done == "UPDATE 0":
            raise _stale()
        return await self.get_view(server_id)


async def _check_url(policy, url: str) -> None:
    from .netsafe import UnsafeURLError

    try:
        await policy.check_url(url, require_resolution=False)
    except UnsafeURLError as e:
        raise ServerError(422, "unsafe_url", f"refused by network policy: {e}") from None


def compute_diff(row: dict, old: CatalogEntry, new: CatalogEntry, erow: asyncpg.Record) -> dict[str, Any]:
    changes: list[dict[str, Any]] = []

    def add(field: str, a: Any, b: Any, affects: bool = False) -> None:
        if a != b:
            changes.append({"field": field, "old": a, "new": b, "credential_affecting": affects})

    inputs = dict(row["inputs"])
    try:
        new_url, new_host, _ = resolve_inputs(new, {k: v for k, v in inputs.items() if k in new.remote.variables})
        unresolved = None
    except InputError as e:
        new_url, new_host, unresolved = None, None, str(e)
    add("title", old.title, new.title)
    add("description", old.description, new.description)
    add("url_template", old.remote.url, new.remote.url)
    add("url", row["url"], new_url, affects=True)
    add("sign_in_host", row["sign_in_host"], new_host, affects=True)
    add("inputs", sorted(old.remote.variables), sorted(new.remote.variables))
    add("auth_methods", [a.method for a in old.recipe.auth], [a.method for a in new.recipe.auth])
    method = row["auth_method"]
    old_opt, new_opt = _entry_option(old, method), _entry_option(new, method)
    method_dropped = new_opt is None
    if method_dropped:
        changes.append({"field": "auth_method", "old": method, "new": None, "credential_affecting": True})
    elif old_opt is not None:
        cfg = row["auth_config"]
        if hasattr(new_opt, "scopes") and not cfg.get("scopes_overridden"):
            add("scopes", list(getattr(old_opt, "scopes", [])), list(new_opt.scopes), affects=True)
        old_rest = old_opt.model_dump(exclude={"scopes", "help", "prerequisites"})
        new_rest = new_opt.model_dump(exclude={"scopes", "help", "prerequisites"})
        add("auth_option", old_rest, new_rest, affects=True)
    add("oauth_endpoints", old.recipe.oauth and old.recipe.oauth.model_dump(),
        new.recipe.oauth and new.recipe.oauth.model_dump(), affects=True)
    add("read_tools", old.recipe.read_tools, new.recipe.read_tools)
    add("tags", old.recipe.tags, new.recipe.tags)
    new_inputs = [k for k in new.remote.variables if k not in old.remote.variables]
    affecting = any(c["credential_affecting"] for c in changes)
    return {
        "server_id": str(row["id"]),
        "entry_id": new.id,
        "current_version": row["catalog_version"],
        "available_version": new.version,
        "update_available": update_available(row, erow),
        "removed": erow["removed_at"] is not None,
        "changes": changes,
        "credential_affecting": affecting,
        "upgrade_note": new.recipe.upgrade_note if affecting else None,
        "warning": "Users will have to reconnect to this server after the update." if affecting else None,
        "auth_method_dropped": method_dropped,
        "new_inputs": new_inputs,
        "unresolved_inputs": unresolved,
    }


__all__ = ["ServerService", "ServerError", "compare_pin", "registrable_domain", "FORBIDDEN_UPSTREAM_HEADERS"]
