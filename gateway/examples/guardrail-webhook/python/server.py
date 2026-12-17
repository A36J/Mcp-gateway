"""Example custom guardrail for the gateway (guardrail.v1), standard library only.

Run it next to the gateway, then create a "Custom (code)" guardrail profile
pointing at it and add its host to GATEWAY_GUARDRAIL_WEBHOOK_HOSTS.

Configuration comes from this service's own environment:

  GUARDRAIL_SIGNING_SECRET  shared secret; requests without a valid
                            X-Gateway-Signature are refused (unset: unchecked)
  GUARDRAIL_BLOCKED_WORDS   comma-separated words that block the request
  GUARDRAIL_PORT            listen port (default 8787)

The policy: any blocked word blocks; long digit runs (card-like numbers) are
redacted. Swap in your own logic (an LLM call, a database lookup, ...) in
`evaluate`. It sees the whole conversation (system, every turn, tool calls
and results) in one provider-independent shape.
"""

import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("GUARDRAIL_SIGNING_SECRET", "")
BLOCKED = [w.strip().lower() for w in os.environ.get("GUARDRAIL_BLOCKED_WORDS", "").split(",") if w.strip()]
DIGITS = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
MAX_SKEW = 300  # seconds


def text_parts(payload):
    """Yield (path, text) for every text-bearing part the payload carries."""

    def walk(parts):
        for p in parts or []:
            if p.get("type") in ("text", "refusal", "reasoning") and isinstance(p.get("text"), str):
                yield p["path"], p["text"]
            yield from walk(p.get("parts"))

    llm = payload.get("llm") or {}
    yield from walk(llm.get("system"))
    for m in llm.get("messages") or []:
        yield from walk(m.get("parts"))
    resp = payload.get("response") or {}
    yield from walk((resp.get("message") or {}).get("parts"))
    mcp = payload.get("mcp") or {}
    yield from walk((mcp.get("result") or {}).get("parts"))


def code_points(text, start_byte, end_byte):
    """Python str offsets are already code points."""
    return start_byte, end_byte


def evaluate(payload):
    spans = []
    for path, text in text_parts(payload):
        low = text.lower()
        for word in BLOCKED:
            if word in low:
                return {"version": "v1", "action": "block", "reason": "This request mentions a blocked topic."}
        for m in DIGITS.finditer(text):
            start, end = code_points(text, m.start(), m.end())
            spans.append({"path": path, "start": start, "end": end, "entity_type": "CARD_NUMBER", "action": "redact"})
    if spans:
        return {"version": "v1", "action": "redact", "entity_types": ["CARD_NUMBER"], "spans": spans}
    return {"version": "v1", "action": "allow"}


def signature_ok(header, body):
    if not SECRET:
        return True
    try:
        fields = dict(kv.split("=", 1) for kv in header.split(","))
        ts, sig = fields["t"], fields["v1"]
    except (KeyError, ValueError):
        return False
    if abs(time.time() - int(ts)) > MAX_SKEW:
        return False
    want = hmac.new(SECRET.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if not signature_ok(self.headers.get("X-Gateway-Signature", ""), body):
            self.send_response(401)
            self.end_headers()
            return
        verdict = evaluate(json.loads(body))
        out = json.dumps(verdict).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass  # never log payloads


if __name__ == "__main__":
    port = int(os.environ.get("GUARDRAIL_PORT", "8787"))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
