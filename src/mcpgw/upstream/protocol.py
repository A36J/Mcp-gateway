"""MCP wire helpers shared by the relay and the probes."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Iterable

# 2024-11-05 is out of scope (its HTTP+SSE transport is not supported).
HANDSHAKE_VERSIONS: tuple[str, ...] = ("2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSIONS: tuple[str, ...] = ("2026-07-28",)
SUPPORTED_VERSIONS: tuple[str, ...] = HANDSHAKE_VERSIONS + MODERN_VERSIONS
LATEST_HANDSHAKE = HANDSHAKE_VERSIONS[-1]
LATEST_MODERN = MODERN_VERSIONS[-1]

PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_INFO_META_KEY = "io.modelcontextprotocol/clientInfo"
CLIENT_CAPABILITIES_META_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"

UNSUPPORTED_PROTOCOL_VERSION = -32022
HEADER_MISMATCH = -32020
INVALID_PARAMS = -32602
METHOD_NOT_FOUND = -32601
INTERNAL_ERROR = -32603

H_SESSION = "mcp-session-id"
H_VERSION = "mcp-protocol-version"
H_METHOD = "mcp-method"
H_NAME = "mcp-name"

GATEWAY_INFO = {"name": "mcpgw", "version": "0.1.0"}


def is_modern(version: str | None) -> bool:
    return version in MODERN_VERSIONS


def error(id_: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": err}


def unsupported_version(id_: Any, requested: str | None, supported: Iterable[str]) -> dict[str, Any]:
    return error(id_, UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version",
                 {"supported": list(supported), "requested": requested})


def is_request(msg: Any) -> bool:
    return isinstance(msg, dict) and "method" in msg and "id" in msg


def is_response(msg: Any) -> bool:
    return isinstance(msg, dict) and "method" not in msg and "id" in msg and ("result" in msg or "error" in msg)


def modern_meta(version: str = LATEST_MODERN) -> dict[str, Any]:
    return {
        PROTOCOL_VERSION_META_KEY: version,
        CLIENT_INFO_META_KEY: GATEWAY_INFO,
        CLIENT_CAPABILITIES_META_KEY: {},
    }


# ---------------------------------------------------------------------------
# Server-sent events
# ---------------------------------------------------------------------------


@dataclass
class SSEEvent:
    data: str = ""
    event: str | None = None
    id: str | None = None
    retry: int | None = None
    comments: list[str] = field(default_factory=list)

    def encode(self) -> bytes:
        lines: list[str] = [f":{c}" for c in self.comments]
        if self.event:
            lines.append(f"event: {self.event}")
        if self.id is not None:
            lines.append(f"id: {self.id}")
        if self.retry is not None:
            lines.append(f"retry: {self.retry}")
        if self.data or not lines:
            lines.extend(f"data: {line}" for line in self.data.split("\n"))
        return ("\n".join(lines) + "\n\n").encode()

    def json(self) -> Any:
        if not self.data.strip():
            return None
        try:
            return json.loads(self.data)
        except ValueError:
            return None


async def parse_sse(chunks: AsyncIterator[bytes]) -> AsyncIterator[SSEEvent]:
    """Incremental SSE parser (WHATWG rules, enough for MCP)."""
    buf = ""
    ev = SSEEvent()
    data_lines: list[str] = []
    seen = False
    async for chunk in chunks:
        buf += chunk.decode("utf-8", errors="replace")
        while True:
            # Accept \r\n, \r and \n line endings.
            idx = min((i for i in (buf.find("\r\n"), buf.find("\n"), buf.find("\r")) if i >= 0), default=-1)
            if idx < 0:
                break
            if buf.startswith("\r\n", idx):
                line, buf = buf[:idx], buf[idx + 2:]
            elif buf[idx] == "\r" and idx == len(buf) - 1:
                break  # might be the first half of \r\n
            else:
                line, buf = buf[:idx], buf[idx + 1:]
            if line == "":
                if seen:
                    ev.data = "\n".join(data_lines)
                    yield ev
                ev, data_lines, seen = SSEEvent(), [], False
                continue
            seen = True
            if line.startswith(":"):
                ev.comments.append(line[1:])
                continue
            name, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
            if name == "data":
                data_lines.append(value)
            elif name == "event":
                ev.event = value
            elif name == "id":
                ev.id = value
            elif name == "retry" and value.isdigit():
                ev.retry = int(value)
    if seen:
        ev.data = "\n".join(data_lines)
        yield ev
