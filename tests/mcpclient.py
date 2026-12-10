"""A tiny raw MCP client for tests: exact control over what goes on the wire."""

from __future__ import annotations

import json
from typing import Any, Callable

import httpx2 as httpx

MODERN = "2026-07-28"


def parse_sse(text: str) -> list[dict[str, Any]]:
    out = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(line[5:].lstrip() for line in block.split("\n") if line.startswith("data:"))
        if data.strip():
            out.append(json.loads(data))
    return out


class RawClient:
    def __init__(self, http: httpx.Client, url: str, headers: dict[str, str]):
        self.http = http
        self.url = url
        self.headers = dict(headers)
        self.session: str | None = None
        self.version: str | None = None
        self.next_id = 1

    def _hdrs(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **self.headers}
        if self.session:
            h["Mcp-Session-Id"] = self.session
        if self.version and self.version not in ("2025-03-26",):
            h["MCP-Protocol-Version"] = self.version
        return {**h, **(extra or {})}

    def post(self, body: Any, extra: dict[str, str] | None = None) -> httpx.Response:
        return self.http.post(self.url, json=body, headers=self._hdrs(extra))

    @staticmethod
    def messages(r: httpx.Response) -> list[dict[str, Any]]:
        if "text/event-stream" in r.headers.get("content-type", ""):
            return parse_sse(r.text)
        if not r.content:
            return []
        data = r.json()
        return data if isinstance(data, list) else [data]

    def request(self, method: str, params: dict | None = None, extra: dict[str, str] | None = None,
                on_server_request: Callable[[dict], dict] | None = None) -> tuple[httpx.Response, dict | None, list[dict]]:
        rid = self.next_id
        self.next_id += 1
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        if on_server_request is None:
            r = self.post(body, extra)
            msgs = self.messages(r)
        else:
            # Stream, answering server-to-client requests as they arrive.
            msgs = []
            with self.http.stream("POST", self.url, json=body, headers=self._hdrs(extra)) as r:
                buf = ""
                for chunk in r.iter_text():
                    buf += chunk
                    while "\n\n" in buf:
                        block, buf = buf.split("\n\n", 1)
                        for m in parse_sse(block + "\n\n"):
                            msgs.append(m)
                            if "method" in m and "id" in m:
                                reply = {"jsonrpc": "2.0", "id": m["id"], "result": on_server_request(m)}
                                ack = self.post(reply)
                                assert ack.status_code == 202, ack.text
        final = next((m for m in msgs if m.get("id") == rid and ("result" in m or "error" in m)), None)
        return r, final, msgs

    def initialize(self, version: str = "2025-11-25") -> dict:
        r, msg, _ = self.request("initialize", {"protocolVersion": version, "capabilities": {"elicitation": {}},
                                                "clientInfo": {"name": "test", "version": "1"}})
        assert r.status_code == 200, r.text
        assert msg and "result" in msg, msg
        self.session = r.headers.get("mcp-session-id")
        self.version = msg["result"]["protocolVersion"]
        ack = self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert ack.status_code == 202, ack.text
        return msg["result"]

    # 2026-07-28
    def modern(self, method: str, params: dict | None = None, *, name: str | None = None,
               version: str = MODERN) -> tuple[httpx.Response, dict | None]:
        p = dict(params or {})
        p["_meta"] = {"io.modelcontextprotocol/protocolVersion": version,
                      "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                      "io.modelcontextprotocol/clientCapabilities": {}}
        extra = {"MCP-Protocol-Version": version, "Mcp-Method": method}
        if name is not None:
            extra["Mcp-Name"] = name
        r, msg, _ = self.request(method, p, extra)
        return r, msg

    def tool_names(self) -> list[str]:
        _, msg, _ = self.request("tools/list")
        assert msg and "result" in msg, msg
        return [t["name"] for t in msg["result"]["tools"]]

    def call(self, name: str, args: dict | None = None, **kw):
        return self.request("tools/call", {"name": name, "arguments": args or {}}, **kw)
