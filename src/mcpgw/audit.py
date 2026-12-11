"""Audit log of tool calls: Postgres plus structured stdout.

Fields: user, server, tool, outcome, latency, protocol version. Arguments
and results are not recorded unless MCPGW_AUDIT_LOG_ARGUMENTS=true (and
results never are).
"""

from __future__ import annotations

import collections
import json
import logging
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import anyio
import asyncpg

log = logging.getLogger("mcpgw.audit")

# Outcomes:
#   ok                      result without isError
#   tool_error              result with isError: true
#   input_required          2026-07-28 InputRequiredResult (the call continues in a retry)
#   error                   JSON-RPC error from upstream
#   denied                  refused by the tool allow-list
#   upstream_auth_required  credential missing, or the upstream rejected it
#   upstream_unreachable    network error or refused by network policy
#   no_response             upstream stream ended without an answer
#   cancelled               client went away before the answer


@dataclass
class AuditRecord:
    user_id: str
    server_id: uuid.UUID
    server_slug: str
    tool: str
    outcome: str
    latency_ms: int
    protocol_version: str | None
    error: str | None = None
    arguments: Any = None
    method: str = "tools/call"


class JsonFormatter(logging.Formatter):
    _std = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}

    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for k, v in record.__dict__.items():
            if k not in self._std and not k.startswith("_"):
                out[k] = v
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


_INSERT = """INSERT INTO audit_log (user_id, server_id, server_slug, tool, outcome, latency_ms, protocol_version,
                 error, arguments, method) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"""


class AuditSink:
    """Audit records go to stdout at once, and to Postgres through a bounded
    queue drained by one background writer (review W17). The relay never waits
    on the database. When the queue is full a record is dropped from Postgres
    (it is still in stdout) and counted in `dropped`; failed batch writes are
    counted in `failed`.
    """

    def __init__(self, pool: asyncpg.Pool, *, log_arguments: bool = False, queue_size: int = 10_000,
                 batch_size: int = 500):
        self.pool = pool
        self.log_arguments = log_arguments
        self.queue_size = queue_size
        self.batch_size = batch_size
        self._queue: collections.deque[AuditRecord] = collections.deque()
        self._wake = anyio.Event()
        self._lock = anyio.Lock()
        self.dropped = 0
        self.failed = 0

    def record_nowait(self, rec: AuditRecord) -> None:
        if not self.log_arguments:
            rec.arguments = None
        fields = asdict(rec)
        fields["server_id"] = str(rec.server_id)
        fields.pop("arguments", None)
        log.info("tool_call", extra={"audit": fields})
        if len(self._queue) >= self.queue_size:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 1000 == 0:
                log.warning("audit queue full; records dropped from Postgres", extra={"dropped": self.dropped})
            return
        self._queue.append(rec)
        self._wake.set()

    async def record(self, rec: AuditRecord) -> None:
        self.record_nowait(rec)

    async def flush(self) -> None:
        """Write everything queued now (used before reads and at shutdown)."""
        async with self._lock:
            while self._queue:
                batch = [self._queue.popleft() for _ in range(min(self.batch_size, len(self._queue)))]
                try:
                    with anyio.CancelScope(shield=True):
                        await self.pool.executemany(_INSERT, [
                            (r.user_id, r.server_id, r.server_slug, r.tool[:256], r.outcome, r.latency_ms,
                             r.protocol_version, (r.error or None) and r.error[:500], r.arguments, r.method)
                            for r in batch])
                except Exception:  # the audit write must never break the relay
                    self.failed += len(batch)
                    log.exception("audit write failed", extra={"failed": self.failed})

    async def run_writer(self) -> None:
        while True:
            await self._wake.wait()
            self._wake = anyio.Event()
            await self.flush()
            await anyio.sleep(0.05)  # batch what arrives meanwhile

    async def query(self, *, server_id: str | None = None, user_id: str | None = None, tool: str | None = None,
                    outcome: str | None = None, since: datetime | None = None, until: datetime | None = None,
                    limit: int = 100, before_id: int | None = None) -> list[dict[str, Any]]:
        where, args = [], []

        def add(cond: str, val: Any) -> None:
            args.append(val)
            where.append(cond.format(n=len(args)))

        if server_id:
            add("server_id = ${n}::uuid", server_id)
        if user_id:
            add("user_id = ${n}", user_id)
        if tool:
            add("tool = ${n}", tool)
        if outcome:
            add("outcome = ${n}", outcome)
        if since:
            add("at >= ${n}", since)
        if until:
            add("at < ${n}", until)
        if before_id:
            add("id < ${n}", before_id)
        args.append(max(1, min(limit, 1000)))
        sql = ("SELECT id, at, user_id, server_id, server_slug, method, tool, outcome, latency_ms, protocol_version,"
               " error, arguments FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "")
               + f" ORDER BY id DESC LIMIT ${len(args)}")
        await self.flush()  # this replica's queued records are visible to its reads
        rows = await self.pool.fetch(sql, *args)
        return [{**dict(r), "server_id": str(r["server_id"])} for r in rows]


async def prune_audit(pool: asyncpg.Pool, retention_days: int) -> int:
    """Delete audit rows older than the retention period. 0 keeps everything."""
    if retention_days <= 0:
        return 0
    n = await pool.fetchval(
        "WITH d AS (DELETE FROM audit_log WHERE at < now() - make_interval(days => $1) RETURNING 1) "
        "SELECT count(*) FROM d", retention_days)
    return int(n or 0)
