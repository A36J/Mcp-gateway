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
