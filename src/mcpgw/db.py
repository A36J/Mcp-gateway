"""Postgres access: a connection pool and a tiny migration runner.

Migrations are plain SQL files in `migrations/`, applied in name order under
a Postgres advisory lock, so any number of replicas can start at once.
"""

from __future__ import annotations

import json
from importlib import resources

import asyncpg

_MIGRATION_LOCK = 0x6D637067  # "mcpg"


async def _init_conn(conn: asyncpg.Connection) -> None:
    for t in ("json", "jsonb"):
        await conn.set_type_codec(t, encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def create_pool(dsn: str) -> asyncpg.Pool:
    pool = await asyncpg.create_pool(dsn, min_size=1, max_size=10, init=_init_conn)
    await migrate(pool)
    return pool


async def migrate(pool: asyncpg.Pool) -> None:
    files = sorted(
        (p for p in resources.files("mcpgw.migrations").iterdir() if p.name.endswith(".sql")),
        key=lambda p: p.name,
    )
    async with pool.acquire() as conn:
        await conn.execute("SELECT pg_advisory_lock($1)", _MIGRATION_LOCK)
        try:
            await conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                " name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
            )
            done = {r["name"] for r in await conn.fetch("SELECT name FROM schema_migrations")}
            for f in files:
                if f.name in done:
                    continue
                async with conn.transaction():
                    await conn.execute(f.read_text())
                    await conn.execute("INSERT INTO schema_migrations (name) VALUES ($1)", f.name)
        finally:
            await conn.execute("SELECT pg_advisory_unlock($1)", _MIGRATION_LOCK)
