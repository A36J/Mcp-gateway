"""Catalog entry format: a standard MCP Registry server.json plus the
`_meta["ai.greenlight/recipe"]` extension.

The recipe models follow the brief's Pydantic sketch. Changes are listed in
DESIGN.md ("Schema changes from §3"); each is marked `# CHANGE:` here.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

RECIPE_KEY = "ai.greenlight/recipe"
SUPPORTED_RECIPE_SCHEMAS = {2}
SERVER_SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"

_PLACEHOLDER = re.compile(r"\{([A-Za-z0-9_]+)\}")
_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_REVERSE_DNS = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def placeholders(template: str) -> set[str]:
    return set(_PLACEHOLDER.findall(template))


def fill(template: str, values: dict[str, str]) -> str:
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)


# --------------------------------------------------------------------------
# Recipe extension
# --------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)  # no secret may ride along


class Choice(_Strict):
    label: str
    sets: dict[str, str] = {}


class InputExtra(_Strict):
    label: str
    pattern: str | None = None
    choices: dict[str, Choice] | None = None
    help: str | None = None
    placeholder: str | None = None

    @field_validator("pattern")
    @classmethod
    def _anchored(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not (v.startswith("^") and v.endswith("$")):
            raise ValueError("pattern must be anchored with ^...$")
        re.compile(v)
        return v


class OAuthEndpoints(_Strict):
    issuer: str
    authorization_url: str
    token_url: str


class NoAuth(_Strict):
    method: Literal["none"]


class OAuthCimd(_Strict):
    method: Literal["oauth_cimd"]
    scopes: list[str] = []


class OAuthDcr(_Strict):
    method: Literal["oauth_dcr"]
    scopes: list[str] = []


TokenAuthMethod = Literal["client_secret_post", "client_secret_basic"]


class OAuthOrgApp(_Strict):
    method: Literal["oauth_org_app"]
    client: Literal["public", "confidential"]
    scopes: list[str] = []
    help: str | None = None
    # CHANGE: optional. How a confidential client authenticates at the token
    # endpoint. Null = pick from the AS metadata (post preferred).
    token_endpoint_auth_method: TokenAuthMethod | None = None


class KeyField(_Strict):
    key: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    label: str
    secret: bool


class ApiKey(_Strict):
    method: Literal["api_key"]
    header: str = "Authorization"
    scheme: str | None
    fields: list[KeyField] = Field(min_length=1, max_length=2)
    help: str | None = None
    prerequisites: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "ApiKey":
        if not _HEADER_NAME.match(self.header):
            raise ValueError(f"invalid header name {self.header!r}")
        if self.header.lower() in FORBIDDEN_UPSTREAM_HEADERS:
            raise ValueError(f"header {self.header!r} cannot carry a credential")
        if self.scheme == "Basic" and len(self.fields) != 2:
            raise ValueError("Basic needs exactly two fields: user, secret")
        if self.scheme != "Basic" and len(self.fields) != 1:
            raise ValueError("only Basic takes two fields")
        if not any(f.secret for f in self.fields):
            raise ValueError("at least one field must be secret")
        return self


# Headers the gateway itself owns on the upstream request.
FORBIDDEN_UPSTREAM_HEADERS = {
    "host", "content-type", "content-length", "accept", "mcp-session-id",
    "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id",
    "connection", "transfer-encoding", "cookie", "x-upstream-authorization",
}

AuthOption = Annotated[NoAuth | OAuthCimd | OAuthDcr | OAuthOrgApp | ApiKey, Field(discriminator="method")]
AUTH_METHODS = ("none", "oauth_cimd", "oauth_dcr", "oauth_org_app", "api_key")


class RecipeMeta(_Strict):
    schema_: Literal[2] = Field(alias="schema")
    id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    inputs: dict[str, InputExtra] = {}
    sign_in_host: str | None
    oauth: OAuthEndpoints | None = None
    auth: list[AuthOption] = Field(min_length=1)
    read_tools: list[str] = []
    tags: list[str] = []
    upgrade_note: str | None = None

    @model_validator(mode="after")
    def _unique_methods(self) -> "RecipeMeta":
        methods = [a.method for a in self.auth]
        if len(set(methods)) != len(methods):
            raise ValueError("an auth method appears twice")
        return self


# --------------------------------------------------------------------------
# Standard server.json part (only the fields we use are typed; the rest is
# kept verbatim in the stored document).
# --------------------------------------------------------------------------


class RemoteVariable(BaseModel):
    model_config = ConfigDict(extra="allow")
    description: str | None = None
    default: str | None = None
    isRequired: bool = False
    isSecret: bool = False
    choices: list[str] | None = None
    format: str | None = None


class Remote(BaseModel):
    model_config = ConfigDict(extra="allow")
    type: str
    url: str
    variables: dict[str, RemoteVariable] = {}
    headers: list[dict[str, Any]] | None = None


class CatalogEntry(BaseModel):
    """A validated catalog entry. `raw` is the original server.json."""

    model_config = ConfigDict(extra="allow")
    name: str
    title: str | None = None
    description: str = ""
    version: str
    websiteUrl: str | None = None
    icons: list[dict[str, Any]] | None = None
    remotes: list[Remote]
    recipe: RecipeMeta

    @property
    def id(self) -> str:
        return self.recipe.id

    @property
    def remote(self) -> Remote:
        return self.remotes[0]


class EntryError(Exception):
    """An entry failed validation. `entry_id` is best-effort for reporting."""

    def __init__(self, entry_id: str | None, name: str | None, message: str):
        super().__init__(message)
        self.entry_id = entry_id
        self.name = name
        self.message = message

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.entry_id, "name": self.name, "error": self.message}


def parse_entry(doc: dict[str, Any]) -> CatalogEntry:
    """Validate one server.json document. Raises EntryError."""
    if not isinstance(doc, dict):
        raise EntryError(None, None, "entry is not an object")
    name = doc.get("name") if isinstance(doc.get("name"), str) else None
    meta = doc.get("_meta") or {}
    recipe_raw = meta.get(RECIPE_KEY) if isinstance(meta, dict) else None
    rid = recipe_raw.get("id") if isinstance(recipe_raw, dict) and isinstance(recipe_raw.get("id"), str) else None

    def fail(msg: str) -> EntryError:
        return EntryError(rid, name, msg)

    if not isinstance(recipe_raw, dict):
        raise fail(f"missing _meta[{RECIPE_KEY!r}]")
    if recipe_raw.get("schema") not in SUPPORTED_RECIPE_SCHEMAS:
        raise fail(f"unknown recipe schema {recipe_raw.get('schema')!r}; supported: {sorted(SUPPORTED_RECIPE_SCHEMAS)}")
    try:
        recipe = RecipeMeta.model_validate(recipe_raw)
        body = {k: v for k, v in doc.items() if k != "_meta"}
        entry = CatalogEntry.model_validate({**body, "recipe": recipe})
    except ValidationError as e:
        raise fail(_short(e)) from None

    _check_cross_rules(entry, fail)
    return entry


def _short(e: ValidationError) -> str:
    parts = []
    for err in e.errors()[:5]:
        loc = ".".join(str(x) for x in err["loc"])
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def _check_cross_rules(entry: CatalogEntry, fail) -> None:
    if not _REVERSE_DNS.match(entry.name):
        raise fail("name must be reverse-DNS 'namespace/name'")
    if not _SEMVER.match(entry.version):
        raise fail(f"version {entry.version!r} is not semver")
    if len(entry.remotes) != 1:
        raise fail("remotes must have exactly one entry")
    remote = entry.remote
    if remote.type == "sse":
        raise fail("remotes[0].type 'sse' (2024-11-05 HTTP+SSE) is not supported")
    if remote.type != "streamable-http":
        raise fail(f"remotes[0].type must be 'streamable-http', got {remote.type!r}")
    if remote.headers:
        # CHANGE: static headers would be shared credentials or config the
        # gateway cannot attribute to a user; credentials are per user.
        raise fail("remotes[0].headers is not supported (credentials are per user)")
    if not remote.url.startswith(("https://", "http://")):
        raise fail("remotes[0].url must be an http(s) URL")  # http only reaches private hosts (netsafe)
    variables = remote.variables
    recipe = entry.recipe
    for key, var in variables.items():
        if var.isSecret:
            # CHANGE: a secret variable would be a shared credential.
            raise fail(f"variable {key!r} is secret; shared secrets are not allowed")
    if set(recipe.inputs) != set(variables):
        raise fail("inputs keys must equal remotes[0].variables keys")

    settable: set[str] = set()
    for key, var in variables.items():
        extra = recipe.inputs[key]
        if (extra.pattern is None) == (extra.choices is None):
            raise fail(f"input {key!r} needs exactly one of pattern or choices")
        if extra.choices is not None:
            if set(extra.choices) != set(var.choices or []):
                raise fail(f"input {key!r}: choices keys must equal the variable's choices")
            for choice in extra.choices.values():
                settable |= set(choice.sets)
        elif var.choices:
            raise fail(f"input {key!r}: variable has choices but input has a pattern")
    # Every choice of a variable must set the same keys, or a derived value
    # could be undefined for some choice.
    for key, extra in recipe.inputs.items():
        if extra.choices:
            sets = {frozenset(c.sets) for c in extra.choices.values()}
            if len(sets) > 1:
                raise fail(f"input {key!r}: every choice must set the same keys")
    if settable & set(variables):
        raise fail("a choice may not set a key that is also a variable")

    known = set(variables) | settable
    for label, template in (("url", remote.url), ("sign_in_host", recipe.sign_in_host or "")):
        unknown = placeholders(template) - known
        if unknown:
            raise fail(f"{label} has unknown placeholders: {sorted(unknown)}")
    if recipe.oauth:
        for u in (recipe.oauth.issuer, recipe.oauth.authorization_url, recipe.oauth.token_url):
            if not u.startswith(("https://", "http://")):
                raise fail("oauth endpoints must be http(s) URLs")


# --------------------------------------------------------------------------
# Resolving an entry's templates with admin inputs
# --------------------------------------------------------------------------


class InputError(ValueError):
    pass


def resolve_inputs(entry: CatalogEntry, inputs: dict[str, str]) -> tuple[str, str | None, dict[str, str]]:
    """Validate admin inputs and return (url, sign_in_host, normalised inputs)."""
    variables = entry.remote.variables
    unknown = set(inputs) - set(variables)
    if unknown:
        raise InputError(f"unknown inputs: {sorted(unknown)}")
    values: dict[str, str] = {}
    derived: dict[str, str] = {}
    for key, var in variables.items():
        extra = entry.recipe.inputs[key]
        value = inputs.get(key)
        if value is None or value == "":
            value = var.default if var.default is not None else None
        if value is None:
            if var.isRequired or extra.choices:
                raise InputError(f"input {key!r} is required")
            value = ""
        if extra.choices is not None:
            if value not in extra.choices:
                raise InputError(f"input {key!r} must be one of {sorted(extra.choices)}")
            derived.update(extra.choices[value].sets)
        elif extra.pattern and not re.fullmatch(extra.pattern, value):
            raise InputError(f"input {key!r} does not match {extra.pattern}")
        if any(c in value for c in "{}?#@\\ \t\r\n") or ".." in value:
            raise InputError(f"input {key!r} contains characters not allowed in a URL template")
        values[key] = value
    allv = {**values, **derived}
    url = fill(entry.remote.url, allv)
    host = fill(entry.recipe.sign_in_host, allv) if entry.recipe.sign_in_host else None
    return url, host, values
