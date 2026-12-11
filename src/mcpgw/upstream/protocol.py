"""MCP wire helpers shared by the relay and the probes."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Iterable

from ..limits import ResponseTooLarge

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

# MCP method names are case-sensitive and lowercase. A request that names one
# of them in another case, or with odd characters, is refused, so an upstream
# that normalises names cannot run a call the gateway did not recognise.
CORE_METHODS = {
    "initialize", "ping", "server/discover", "subscriptions/listen", "tools/list", "tools/call",
    "resources/list", "resources/read", "resources/templates/list", "resources/subscribe", "resources/unsubscribe",
    "prompts/list", "prompts/get", "completion/complete", "logging/setLevel", "sampling/createMessage",
    "elicitation/create", "roots/list",
}
_CORE_FOLDED = {m.lower() for m in CORE_METHODS}
MODERN_ERRORS = {HEADER_MISMATCH, -32021}  # MissingRequiredClientCapability


def bad_method(method: Any) -> bool:
    if not isinstance(method, str) or not method:
        return True
    # Core method names are ASCII. Non-ASCII names are refused outright, so
    # look-alikes (U+2215 "∕", U+017F "ſ", dotless "ı", zero-width spaces)
    # cannot pass for a core method at an upstream that normalises them.
    if not method.isascii():
        return True
    if method in CORE_METHODS or method.startswith("notifications/"):
        return False
    # Custom methods are allowed, unless they mimic a core method or carry
    # whitespace or control characters.
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in method):
        return True
    return method.lower() in _CORE_FOLDED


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


_NAME_FIELDS = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def validate_message(m: dict[str, Any]) -> str | None:
    """JSON-RPC shape checks before any field is used (review W10)."""
    if "id" in m:
        rid = m["id"]
        if isinstance(rid, bool) or not (rid is None or isinstance(rid, (str, int))):
            return "id must be a string, an integer or null"
        if isinstance(rid, str) and len(rid) > 256:
            return "id is too long"
    if "method" in m:
        if not isinstance(m["method"], str):
            return "method must be a string"
        if "params" in m and not isinstance(m["params"], (dict, list)):
            return "params must be an object"
        field = _NAME_FIELDS.get(m["method"])
        if field is not None:
            params = m.get("params")
            if not isinstance(params, dict) or not isinstance(params.get(field), str):
                return f"params.{field} must be a string"
    return None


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


async def parse_sse(chunks: AsyncIterator[bytes], max_event: int | None = None) -> AsyncIterator[SSEEvent]:
    """Incremental SSE parser (WHATWG rules, enough for MCP).

    `max_event` bounds one event (and any partial line), so an upstream cannot
    grow the buffer without limit by never ending an event.
    """
    buf = ""
    ev = SSEEvent()
    data_lines: list[str] = []
    data_size = 0
    seen = False
    async for chunk in chunks:
        buf += chunk.decode("utf-8", errors="replace")
        if max_event is not None and len(buf) + data_size > max_event:
            raise ResponseTooLarge(f"SSE event larger than {max_event} bytes")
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
                ev, data_lines, seen, data_size = SSEEvent(), [], False, 0
                continue
            if line.startswith(":"):
                if not seen:
                    # A standalone comment (e.g. a keep-alive): pass it on now,
                    # without waiting for a blank line that may never come.
                    yield SSEEvent(comments=[line[1:]])
                else:
                    # Comment lines inside an event count toward its size (W8).
                    data_size += len(line)
                    if max_event is not None and data_size > max_event:
                        raise ResponseTooLarge(f"SSE event larger than {max_event} bytes")
                    ev.comments.append(line[1:])
                continue
            seen = True
            name, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
            if name == "data":
                data_lines.append(value)
                data_size += len(value)
            elif name == "event":
                ev.event = value
            elif name == "id":
                ev.id = value
            elif name == "retry" and value.isdigit():
                ev.retry = int(value)
    if seen:
        ev.data = "\n".join(data_lines)
        yield ev


# ---------------------------------------------------------------------------
# 2026-07-28 standard request headers (Streamable HTTP §Request Metadata)
# ---------------------------------------------------------------------------

# Methods whose name (or URI) is mirrored in Mcp-Name, and the body field.
NAME_BEARING = {"tools/call": "name", "resources/read": "uri", "prompts/get": "name"}
_B64_PREFIX, _B64_SUFFIX = "=?base64?", "?="


def decode_header_value(value: str) -> str:
    """Undo the `=?base64?...?=` sentinel encoding. Raises ValueError if malformed."""
    import base64
    import binascii

    if value.startswith(_B64_PREFIX) and value.endswith(_B64_SUFFIX) and len(value) >= len(_B64_PREFIX) + len(_B64_SUFFIX):
        try:
            return base64.b64decode(value[len(_B64_PREFIX):-len(_B64_SUFFIX)], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as e:
            raise ValueError("malformed Base64 header value") from e
    return value


def _header_safe(value: str) -> bool:
    return all(c == "\t" or 0x20 <= ord(c) <= 0x7E for c in value)


def check_modern_headers(headers: Any, msg: dict[str, Any]) -> str | None:
    """Validate the mirrored headers of a 2026-07-28 request. Returns an error message or None.

    The gateway enforces policy (the tool allow-list) on the body, and the
    upstream or another intermediary may route on the headers, so the two
    must agree (the spec's HeaderMismatch rule, -32020).
    """
    version = headers.get(H_VERSION)
    method = headers.get(H_METHOD)
    for label, value in ((H_VERSION, version), (H_METHOD, method), (H_NAME, headers.get(H_NAME))):
        if value is not None and not _header_safe(value):
            return f"{label} header has invalid characters"
    if version is None:
        return "MCP-Protocol-Version header is required"
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    if meta.get(PROTOCOL_VERSION_META_KEY) != version:
        return "MCP-Protocol-Version header does not match _meta io.modelcontextprotocol/protocolVersion"
    if method is None:
        return "Mcp-Method header is required"
    if method != msg.get("method"):
        return "Mcp-Method header does not match the request body's method"
    field_name = NAME_BEARING.get(method)
    if field_name:
        raw = headers.get(H_NAME)
        if raw is None:
            return f"Mcp-Name header is required for {method}"
        try:
            name = decode_header_value(raw)
        except ValueError as e:
            return f"Mcp-Name header: {e}"
        if name != params.get(field_name):
            return f"Mcp-Name header does not match the request body's {field_name!r}"
    return None
