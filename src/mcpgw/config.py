"""Deployment configuration, read from MCPGW_* environment variables.

Every replica must get the same values; nothing here is per-replica.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing import Annotated


def _csv(value: str | list[str]) -> list[str]:
    if isinstance(value, list):
        return value
    return [v.strip() for v in value.split(",") if v.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MCPGW_", extra="ignore")

    # --- storage -----------------------------------------------------------
    database_url: str = "postgresql://mcpgw:mcpgw@localhost:5432/mcpgw"

    # --- this gateway ------------------------------------------------------
    # Public base URL clients use to reach the gateway (no trailing slash).
    public_url: str = "http://localhost:8080"
    # Namespace for the per-user MCP Registry API (server.json `name` prefix).
    registry_namespace: str = "local.mcpgw"
    # Hosts that are this gateway's own services. Upstreams there are refused.
    own_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # --- secrets (32+ random bytes, base64url) ------------------------------
    # Encrypts confidential org-app client secrets at rest.
    secret_key: str = ""
    # Seals upstream session ids into the gateway's Mcp-Session-Id.
    session_key: str = ""

    # --- inbound auth (client -> gateway) ----------------------------------
    jwt_issuer: str = "http://localhost:9000/idp"
    jwt_jwks_url: str = ""  # default: OIDC discovery on the issuer
    # Required: the gateway refuses to start without it (a token minted for
    # another app must not be accepted here).
    jwt_audience: str = ""
    jwt_user_claim: str = "sub"
    jwt_groups_claim: str = "groups"
    jwt_admin_group: str = "mcp-admins"

    # --- catalog feed -------------------------------------------------------
    feed_url: str = ""  # base URL holding index.json and versions/
    # Ed25519 public keys (base64 raw 32 bytes), comma-separated, for rotation.
    feed_public_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)
    feed_poll_seconds: int = 900
    # Refuse an index whose sequence is lower (stops a replayed old index on a
    # fresh database). Raise it when rotating keys or after an incident.
    feed_min_sequence: int = 0

    # --- OAuth for upstreams ------------------------------------------------
    # redirect_uris published in the CIMD document.
    cimd_redirect_uris: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://127.0.0.1:8765/callback"]
    )
    cimd_client_name: str = "MCP Gateway client"
    discovery_cache_seconds: int = 60

    # --- network safety -----------------------------------------------------
    # DEV/TEST ONLY: let upstreams live on loopback. Never set in production.
    unsafe_allow_loopback: bool = False
    # Optional outbound HTTP proxy. When set, the connect-time IP check sees
    # the proxy, so only the pre-request DNS check applies (see DESIGN.md).
    outbound_proxy: str = ""
    upstream_timeout_seconds: float = 30.0
    # Each upstream origin gets its own connection pool of this size; a full
    # pool answers 503 upstream_busy after the pool timeout.
    upstream_host_max_connections: int = 50
    upstream_pool_timeout_seconds: float = 5.0
    # Calls in flight per (user, server) on one replica; past it, 429 at once.
    max_concurrent_per_user_server: int = 16
    # Total bytes relayed on one SSE response, except subscriptions/listen
    # and the 2025 GET stream, which are long-lived by design.
    max_stream_bytes: int = 64 * 1024 * 1024

    # --- audit --------------------------------------------------------------
    audit_log_arguments: bool = False
    audit_retention_days: int = 90  # 0 keeps audit rows forever
    audit_queue_size: int = 10_000

    _split = field_validator("own_hosts", "feed_public_keys", "cimd_redirect_uris", mode="before")(
        classmethod(lambda cls, v: _csv(v)))

    def model_post_init(self, __context: object) -> None:  # noqa: D401
        self.public_url = self.public_url.rstrip("/")
        if self.feed_url:
            self.feed_url = self.feed_url.rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()
