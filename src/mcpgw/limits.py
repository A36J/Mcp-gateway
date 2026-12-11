"""Bounded reading of responses from servers the gateway does not control.

httpx decodes `Content-Encoding` a whole network chunk at a time, so a few
hundred bytes of gzip can become hundreds of MiB in one step (a gzip bomb).
These helpers read the raw bytes and decompress them ourselves with a bounded
output per step, stopping at a cap.
"""

from __future__ import annotations

import zlib
from typing import AsyncIterator

import httpx2 as httpx

MAX_JSON_BYTES = 16 * 1024 * 1024  # one JSON-RPC response or metadata document
MAX_EVENT_BYTES = 16 * 1024 * 1024  # one SSE event; a stream as a whole may run long
MAX_METADATA_BYTES = 1024 * 1024  # discovery documents, token responses
_STEP = 64 * 1024

# Ask upstreams not to compress; anything compressed anyway is decoded with bounds.
NO_COMPRESSION = {"accept-encoding": "identity"}


class ResponseTooLarge(Exception):
    pass


class UnsupportedEncoding(Exception):
    pass


def _decompressor(encoding: str):
    enc = encoding.strip().lower()
    if enc in ("", "identity"):
        return None
    if enc in ("gzip", "x-gzip"):
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if enc == "deflate":
        return zlib.decompressobj()
    raise UnsupportedEncoding(f"unsupported Content-Encoding {encoding!r}")


async def iter_bounded(resp: httpx.Response, cap: int | None) -> AsyncIterator[bytes]:
    """Decoded body chunks, never more than `_STEP` bytes at a time, at most `cap` in total."""
    decomp = _decompressor(resp.headers.get("content-encoding", ""))
    total = 0

    def count(n: int) -> None:
        nonlocal total
        total += n
        if cap is not None and total > cap:
            raise ResponseTooLarge(f"response larger than {cap} bytes")

    async for raw in resp.aiter_raw():
        if decomp is None:
            count(len(raw))
            yield raw
            continue
        data = raw
        while data:
            out = decomp.decompress(data, _STEP)
            data = decomp.unconsumed_tail
            if out:
                count(len(out))
                yield out
    if decomp is not None:
        tail = decomp.flush(_STEP)
        if tail:
            count(len(tail))
            yield tail


async def read_bounded(resp: httpx.Response, cap: int) -> bytes:
    chunks = []
    async for chunk in iter_bounded(resp, cap):
        chunks.append(chunk)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# Inbound bodies (review W9): one ASGI middleware for every route
# ---------------------------------------------------------------------------

MAX_INBOUND_BYTES = 1024 * 1024  # admin and client API bodies
MAX_INBOUND_MCP_BYTES = 8 * 1024 * 1024  # one JSON-RPC message to /mcp/{id}


class BodyTooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """Counts request body bytes as they arrive and stops at the cap.

    A declared Content-Length over the cap is refused before anything is read.
    A chunked body is refused on the chunk that crosses the cap; later chunks
    are never awaited. (The same chunked-receive approach as ContextForge's
    `_drain_request_body`, but answering 413.)
    """

    def __init__(self, app, *, default_limit: int = MAX_INBOUND_BYTES, prefix_limits: dict[str, int] | None = None):
        self.app = app
        self.default_limit = default_limit
        self.prefix_limits = prefix_limits or {}

    def _limit(self, path: str) -> int:
        for prefix, limit in self.prefix_limits.items():
            if path.startswith(prefix):
                return limit
        return self.default_limit

    @staticmethod
    async def _refuse(send, limit: int) -> None:
        body = ('{"error":{"code":"request_too_large","forwarded":false,"message":"request body larger than %d bytes"}}' % limit).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self._limit(scope.get("path", ""))
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        return await self._refuse(send, limit)
                except ValueError:
                    return await self._refuse(send, limit)
        total = 0
        started = False

        async def counted_receive():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > limit:
                    raise BodyTooLarge()
            return message

        async def tracked_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counted_receive, tracked_send)
        except BodyTooLarge:
            if not started:
                await self._refuse(send, limit)
