"""Signed catalog feed: fetch, verify, validate, store. See FEED_FORMAT.md.

Any failure (unreachable feed, bad signature, hash mismatch, rollback,
unparseable catalog) leaves the last good catalog in place and is recorded
in `catalog_state.last_error`. Invalid entries are skipped one by one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import asyncpg
import httpx2 as httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..limits import NO_COMPRESSION, ResponseTooLarge, UnsupportedEncoding, read_bounded
from .models import CatalogEntry, EntryError, parse_entry

log = logging.getLogger("mcpgw.catalog")

_POLL_LOCK = 0x6D637066  # "mcpf"
_VERSION_RE = r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$"


class FeedError(Exception):
    pass


def canonical_hash(doc: Any) -> str:
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load_public_keys(b64_keys: list[str]) -> list[Ed25519PublicKey]:
    keys = []
    for k in b64_keys:
        k = k.strip().replace("-", "+").replace("_", "/")
        raw = base64.b64decode(k + "=" * (-len(k) % 4))
        keys.append(Ed25519PublicKey.from_public_bytes(raw))
    return keys


def verify_index(index_bytes: bytes, sig_bytes: bytes, keys: list[Ed25519PublicKey]) -> None:
    if not keys:
        raise FeedError("no feed public key configured")
    try:
        sig_doc = json.loads(sig_bytes)
        if sig_doc.get("alg") != "Ed25519":
            raise FeedError(f"unsupported signature alg {sig_doc.get('alg')!r}")
        sig = base64.b64decode(sig_doc["sig"])
    except (ValueError, KeyError, TypeError) as e:
        raise FeedError(f"malformed index.json.sig: {e}") from e
    for key in keys:
        try:
            key.verify(sig, index_bytes)
            return
        except InvalidSignature:
            continue
    raise FeedError("index.json signature does not verify with any configured key")


@dataclass
class ParsedIndex:
    sequence: int
    latest: str
    sha256: str


def parse_index(index_bytes: bytes) -> ParsedIndex:
    import re

    try:
        doc = json.loads(index_bytes)
        if doc.get("schema") != 1:
            raise FeedError(f"unsupported index schema {doc.get('schema')!r}")
        seq = doc["sequence"]
        latest = doc["latest"]
        if not isinstance(seq, int) or not isinstance(latest, str) or not re.match(_VERSION_RE, latest):
            raise FeedError("index.json: bad sequence or latest")
        match = [v for v in doc["versions"] if v.get("version") == latest]
        if len(match) != 1:
            raise FeedError(f"index.json: latest {latest!r} is not listed exactly once in versions")
        sha = match[0]["sha256"]
        if not isinstance(sha, str) or len(sha) != 64:
            raise FeedError("index.json: bad sha256")
        expires = doc.get("expires_at")
        if expires is not None:
            when = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
            if when.tzinfo is None or when <= datetime.now(timezone.utc):
                raise FeedError(f"index.json expired at {expires}")
        return ParsedIndex(sequence=seq, latest=latest, sha256=sha.lower())
    except FeedError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise FeedError(f"malformed index.json: {e}") from e


def parse_catalog(body: bytes, version: str) -> tuple[list[CatalogEntry], list[dict[str, Any]], list[dict]]:
    """Return (valid entries, skipped [{id,name,error}], raw docs of valid entries)."""
    try:
        doc = json.loads(body)
    except ValueError as e:
        raise FeedError(f"catalog.json is not JSON: {e}") from e
    if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("entries"), list):
        raise FeedError("catalog.json: expected {schema: 1, version, entries: [...]}")
    if doc.get("version") != version:
        raise FeedError(f"catalog.json version {doc.get('version')!r} != index latest {version!r}")
    entries: list[CatalogEntry] = []
    raws: list[dict] = []
    skipped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, raw in enumerate(doc["entries"]):
        try:
            entry = parse_entry(raw)
            if entry.id in seen:
                raise EntryError(entry.id, entry.name, f"duplicate recipe id {entry.id!r}")
            seen.add(entry.id)
            entries.append(entry)
            raws.append(raw)
        except EntryError as e:
            skipped.append({"index": i, **e.as_dict()})
    return entries, skipped, raws


MAX_INDEX_BYTES = 1024 * 1024
MAX_SIG_BYTES = 64 * 1024
MAX_CATALOG_BYTES = 32 * 1024 * 1024


class FeedClient:
    def __init__(self, pool: asyncpg.Pool, *, base_url: str, public_keys: list[str],
                 http: httpx.AsyncClient | None = None, min_sequence: int = 0):
        self.pool = pool
        self.base_url = base_url.rstrip("/")
        self.keys = load_public_keys(public_keys) if public_keys else []
        # Callers pass a SafeTransport client (network policy, no redirects);
        # the fallback is for tools and tests only.
        self.http = http or httpx.AsyncClient(timeout=30, follow_redirects=False)
        # A fresh database has no sequence to compare with; this floor stops a
        # replayed old (validly signed) index from being loaded then (W16).
        self.min_sequence = min_sequence

    async def _get(self, path: str, cap: int, headers: dict[str, str] | None = None) -> tuple[httpx.Response, bytes]:
        """GET with no redirects and a size cap (W16)."""
        req = self.http.build_request("GET", f"{self.base_url}/{path}", headers={**(headers or {}), **NO_COMPRESSION})
        r = await self.http.send(req, stream=True, follow_redirects=False)
        try:
            if r.status_code == 304:
                return r, b""
            if r.status_code != 200:
                raise FeedError(f"feed {path}: HTTP {r.status_code}" + (" (redirects are not followed)"
                                                                       if 300 <= r.status_code < 400 else ""))
            try:
                return r, await read_bounded(r, cap)
            except (ResponseTooLarge, UnsupportedEncoding) as e:
                raise FeedError(f"feed {path}: {e}") from e
        finally:
            await r.aclose()

    async def poll(self, *, force: bool = False, wait: bool = False, min_age: float | None = None) -> dict[str, Any]:
        """Poll once if this replica wins the lock. Returns the catalog status.

        `min_age` skips the poll when another replica checked more recently,
        so N replicas still poll about once per interval.
        """
        async with self.pool.acquire() as conn:
            if wait:
                await conn.execute("SELECT pg_advisory_lock($1)", _POLL_LOCK)
                got = True
            else:
                got = await conn.fetchval("SELECT pg_try_advisory_lock($1)", _POLL_LOCK)
            if got:
                try:
                    if min_age is not None and not force:
                        age = await conn.fetchval(
                            "SELECT extract(epoch FROM now() - last_check_at) FROM catalog_state WHERE id=1")
                        if age is not None and float(age) < min_age:
                            return await catalog_status(self.pool)
                    await self._poll_locked(conn, force=force)
                finally:
                    await conn.execute("SELECT pg_advisory_unlock($1)", _POLL_LOCK)
        return await catalog_status(self.pool)

    async def _poll_locked(self, conn: asyncpg.Connection, *, force: bool) -> None:
        state = await conn.fetchrow("SELECT * FROM catalog_state WHERE id = 1")
        now = datetime.now(timezone.utc)
        if not self.base_url:
            await conn.execute("UPDATE catalog_state SET last_check_at=$1, last_error=$2 WHERE id=1",
                               now, "no feed URL configured")
            return
        try:
            changed = await self._fetch_and_store(conn, state, force=force)
        except (FeedError, httpx.HTTPError) as e:
            msg = str(e) if isinstance(e, FeedError) else f"feed unreachable: {type(e).__name__}: {e}"
            log.warning("catalog poll failed; keeping last good catalog", extra={"error": msg})
            await conn.execute(
                "UPDATE catalog_state SET last_check_at=$1, last_error=$2, failure_count=failure_count+1,"
                " feed_url=$3 WHERE id=1", now, msg, self.base_url)
            return
        await conn.execute(
            "UPDATE catalog_state SET last_check_at=$1, last_success_at=$1, last_error=NULL,"
            " failure_count=0, feed_url=$2 WHERE id=1", now, self.base_url)
        if changed:
            log.info("catalog updated", extra={"version": changed})

    async def _fetch_and_store(self, conn: asyncpg.Connection, state: asyncpg.Record, *, force: bool) -> str | None:
        headers = {}
        same_feed = state["feed_url"] == self.base_url
        if not force and same_feed and state["version"]:
            if state["index_etag"]:
                headers["If-None-Match"] = state["index_etag"]
            if state["index_last_modified"]:
                headers["If-Modified-Since"] = state["index_last_modified"]
        r, index_bytes = await self._get("index.json", MAX_INDEX_BYTES, headers)
        if r.status_code == 304:
            return None
        _, sig = await self._get("index.json.sig", MAX_SIG_BYTES)
        verify_index(index_bytes, sig, self.keys)
        index = parse_index(index_bytes)

        if index.sequence < self.min_sequence:
            raise FeedError(f"index sequence {index.sequence} is below the configured minimum {self.min_sequence}")
        if same_feed and state["sequence"] is not None and index.sequence < state["sequence"]:
            raise FeedError(f"index sequence {index.sequence} is older than loaded {state['sequence']} (rollback refused)")

        etag, lm = r.headers.get("etag"), r.headers.get("last-modified")
        if same_feed and index.latest == state["version"] and index.sha256 == state["sha256"] and not force:
            await conn.execute("UPDATE catalog_state SET index_etag=$1, index_last_modified=$2, sequence=$3 WHERE id=1",
                               etag, lm, index.sequence)
            return None

        _, catalog_bytes = await self._get(f"versions/{index.latest}/catalog.json", MAX_CATALOG_BYTES)
        digest = hashlib.sha256(catalog_bytes).hexdigest()
        if digest != index.sha256:
            raise FeedError(f"catalog {index.latest} sha256 mismatch: index says {index.sha256}, got {digest}")
        entries, skipped, raws = parse_catalog(catalog_bytes, index.latest)
        await self._store(conn, index, entries, skipped, raws, digest, etag, lm)
        return index.latest

    async def _store(self, conn, index: ParsedIndex, entries, skipped, raws, digest, etag, lm) -> None:
        now = datetime.now(timezone.utc)
        async with conn.transaction():
            present: set[str] = set()
            for entry, raw in zip(entries, raws, strict=True):
                present.add(entry.id)
                await conn.execute(
                    """INSERT INTO catalog_entries (id, name, version, sha256, catalog_version, document, removed_at)
                       VALUES ($1,$2,$3,$4,$5,$6,NULL)
                       ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, version=EXCLUDED.version,
                         sha256=EXCLUDED.sha256, catalog_version=EXCLUDED.catalog_version,
                         document=EXCLUDED.document, removed_at=NULL""",
                    entry.id, entry.name, entry.version, canonical_hash(raw), index.latest, raw)
            # Entries skipped as invalid keep their last good row: a partial
            # set cannot tell "removed" from "broken" (same rule as Obot).
            kept = {s["id"] for s in skipped if s.get("id")}
            await conn.execute(
                "UPDATE catalog_entries SET removed_at=$1 WHERE removed_at IS NULL"
                " AND NOT (id = ANY($2::text[]))", now, list(present | kept))
            # Servers follow their entry: detached while it is gone.
            await conn.execute(
                """UPDATE servers s SET detached_at = $1 FROM catalog_entries e
                   WHERE s.catalog_entry_id = e.id AND e.removed_at IS NOT NULL AND s.detached_at IS NULL""", now)
            await conn.execute(
                """UPDATE servers s SET detached_at = NULL FROM catalog_entries e
                   WHERE s.catalog_entry_id = e.id AND e.removed_at IS NULL AND s.detached_at IS NOT NULL""")
            await conn.execute(
                """UPDATE catalog_state SET version=$1, sequence=$2, sha256=$3, index_etag=$4,
                   index_last_modified=$5, loaded_at=$6, skipped=$7 WHERE id=1""",
                index.latest, index.sequence, digest, etag, lm, now, skipped)


async def catalog_status(pool: asyncpg.Pool) -> dict[str, Any]:
    row = await pool.fetchrow("SELECT * FROM catalog_state WHERE id = 1")
    count = await pool.fetchval("SELECT count(*) FROM catalog_entries WHERE removed_at IS NULL")
    return {
        "feed_url": row["feed_url"],
        "version": row["version"],
        "sequence": row["sequence"],
        "loaded_at": row["loaded_at"],
        "last_check_at": row["last_check_at"],
        "last_success_at": row["last_success_at"],
        "last_error": row["last_error"],
        "failure_count": row["failure_count"],
        "skipped": row["skipped"],
        "entry_count": count,
    }
