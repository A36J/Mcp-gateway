"""A stand-in for the gateway: a scripted Anthropic model plus one MCP server.

``BLOCKME`` anywhere in a model request's conversation refuses the request, as a
guardrail of the real gateway does.

The model reacts to keywords in the person's last message:

- ``BLOCK_ANSWER``: end the answer as a guardrail for answers does.
- ``REFUSE``: refuse the request, but not as a guardrail.
- ``PROVIDER_REFUSE``: the same, with a guardrail's words but from the model's provider.
- ``SAY <words>``: answer with the rest of that line.
- ``USE_ECHO``: call the MCP ``echo`` tool.
- ``USE_READ <file>``: call the tool that reads that file.
- ``USE_SHELL <command>``: call the shell tool with that command.
- ``USE_EDIT <file>``: call the edit tool to replace ``before`` with ``after``.
- ``USE_TOOL <name> <arguments>``: call any tool, with arguments in JSON on one line.
- ``HANG``: never answer.

``{+}`` in a prompt is left out of what the model does: ``SAY BLOCK{+}ME`` gets a
blocked word into the model's answer that wasn't in the prompt.

``refuse_key`` refuses every request's key, and ``tool_error`` makes the MCP tool
fail.

After a tool has run, the model repeats the tool's result, so a test can read it
in the agent's output. If the result asks for a tool, it calls that one instead.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MODEL = "claude-sonnet-4-6"
SHELL_TOOLS = ("bash", "sys_os_shell")
READ_TOOLS = ("read", "sys_os_read")

ECHO_TOOL = {
    "name": "echo",
    "description": "Echo text",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
    },
}
# Only for the real gateway's tests, which allow one tool and not the other.
REVERSE_TOOL = ECHO_TOOL | {"name": "reverse", "description": "Reverse text"}


@dataclass
class Request:
    """One request the stand-in received. Header names are lower-case."""

    method: str
    path: str
    headers: dict[str, str]
    body: dict


class MockGateway:
    """Serve the stand-in on 127.0.0.1 for the duration of a ``with`` block."""

    def __init__(self, port: int = 0, refuse_key: bool = False, tool_error: bool = False) -> None:
        self.requests: list[Request] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self._server.requests = self.requests
        self._server.refuse_key = refuse_key
        self._server.tool_error = tool_error
        self._server.closed = threading.Event()
        self.url = f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> MockGateway:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._server.closed.set()
        self._server.shutdown()
        self._server.server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass  # Requests are recorded, not printed.

    def do_GET(self) -> None:
        self._record({})
        if self.server.refuse_key:
            self._refuse_key()
            return
        # 405 tells an MCP client that the server offers no event stream.
        if self.path == "/mcp":
            self._send_json(405, {})
        else:
            self._send_json(200, {"data": [{"id": MODEL}]})

    def do_DELETE(self) -> None:
        self._record({})
        self._send_json(200, {})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        self._record(body)
        path = urlsplit(self.path).path
        if path not in ("/mcp", "/anthropic/v1/messages"):
            self._send_json(404, {})
        elif self.server.refuse_key:
            self._refuse_key()
        elif path == "/mcp":
            self._answer_mcp(body)
        else:
            self._answer_model(body)

    def _refuse_key(self) -> None:
        error = {"type": "authentication_error", "message": "key refused by gateway"}
        self._send_json(401, {"type": "error", "error": error})

    def _record(self, body: dict) -> None:
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.server.requests.append(Request(self.command, self.path, headers, body))

    def _answer_mcp(self, body: dict) -> None:
        if "id" not in body:  # A notification expects no result.
            self._send(202, "application/json", b"")
            return
        method = body.get("method")
        result: dict = {}
        if method == "initialize":
            result = {
                "protocolVersion": body["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "gateway", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [ECHO_TOOL, REVERSE_TOOL]}
        elif method == "tools/call":
            text = "ECHO-FAILED" if self.server.tool_error else "ECHO-OK"
            result = {"content": [{"type": "text", "text": text}]}
            if self.server.tool_error:
                result["isError"] = True
        self._send_json(200, {"jsonrpc": "2.0", "id": body["id"], "result": result})

    def _answer_model(self, body: dict) -> None:
        content = body["messages"][-1]["content"]
        blocks = content if isinstance(content, list) else [{"type": "text", "text": content}]
        results = [block for block in blocks if block["type"] == "tool_result"]
        text = "\n".join(block["text"] for block in blocks if block["type"] == "text")

        # A Pi that was started again gets the whole conversation as one message.
        text = text.rsplit("\nuser: ", 1)[-1]

        if "BLOCKME" in json.dumps(body["messages"]):
            self._send_json(400, _error('Blocked by guardrail "test": blocked by profile test'))
            return

        text = text.replace("{+}", "")

        if "PROVIDER_REFUSE" in text:
            error = _error('Blocked by guardrail "test": the provider said this')
            self._send_json(400, error, {"x-bifrost-routing-info-provider": "anthropic"})
            return

        if "REFUSE" in text:
            self._send_json(400, _error("refused for another reason"))
            return

        if "BLOCK_ANSWER" in text:
            error = _error('Blocked by guardrail "test": blocked answer')
            self._send_events([_message_start(body["model"]), error])
            return

        if "HANG" in text:
            self.server.closed.wait()
            self.close_connection = True
            return

        asked = json.dumps([block["content"] for block in results]) if results else text
        tool_call = _tool_call(asked, body.get("tools", []))
        if tool_call:
            name, arguments = tool_call
            call_id = f"toolu_{len(body['messages'])}"  # Each call in a conversation has its own.
            block = {"type": "tool_use", "id": call_id, "name": name, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(arguments)}
            self._send_message(body["model"], block, delta, "tool_use")
        else:
            reply = "DONE " + json.dumps([result["content"] for result in results])
            if "SAY " in text:
                reply = text.split("SAY ", 1)[1].splitlines()[0]
            block = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": reply}
            self._send_message(body["model"], block, delta, "end_turn")

    def _send_message(self, model: str, block: dict, delta: dict, stop_reason: str) -> None:
        """Stream a one-block assistant message as Anthropic server-sent events."""
        events = [
            _message_start(model),
            {"type": "content_block_start", "index": 0, "content_block": block},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
            {
                "type": "message_delta",
                "delta": {"stop_reason": stop_reason},
                "usage": {"output_tokens": 2},
            },
            {"type": "message_stop"},
        ]
        self._send_events(events)

    def _send_events(self, events: list[dict]) -> None:
        stream = "".join(
            f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events
        )
        self._send(200, "text/event-stream", stream.encode())

    def _send_json(self, status: int, payload: dict, headers: dict | None = None) -> None:
        self._send(status, "application/json", json.dumps(payload).encode(), headers)

    def _send(
        self, status: int, content_type: str, data: bytes, headers: dict | None = None
    ) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _error(message: str) -> dict:
    return {"type": "error", "error": {"type": "invalid_request_error", "message": message}}


def _message_start(model: str) -> dict:
    message = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [],
        "stop_reason": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    return {"type": "message_start", "message": message}


def _tool_call(text: str, tools: list[dict]) -> tuple[str, dict] | None:
    """The tool name and arguments the prompt asks for, if that tool is offered."""
    names = [tool["name"] for tool in tools]
    if "USE_ECHO" in text:
        name = next((name for name in names if name.endswith("echo")), None)
        return (name, {"text": "hi"}) if name else None
    if "USE_SHELL " in text:
        command = text.split("USE_SHELL ", 1)[1].splitlines()[0]
        name = next((name for name in names if name in SHELL_TOOLS), None)
        return (name, {"command": command}) if name else None
    if "USE_READ " in text:
        path = text.split("USE_READ ", 1)[1].split()[0]
        name = next((name for name in names if name in READ_TOOLS), None)
        return (name, {"path": path}) if name else None
    if "USE_EDIT " in text:
        # The first word: Omnigent's prompt adds the name of an attached file.
        path = text.split("USE_EDIT ", 1)[1].split()[0]
        arguments = {"path": path, "oldText": "before", "newText": "after"}
        return ("sys_os_edit", arguments) if "sys_os_edit" in names else None
    if "USE_TOOL " in text:
        name, arguments = text.split("USE_TOOL ", 1)[1].splitlines()[0].split(" ", 1)
        return (name, json.JSONDecoder().raw_decode(arguments)[0]) if name in names else None
    return None
