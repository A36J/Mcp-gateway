# Custom (code) guardrail examples

A custom guardrail is an HTTP service you run. For each rule that uses it,
the gateway sends a `guardrail.v1` payload, and the service answers with a
verdict. The JSON Schema is served at `GET /api/guardrails/webhook/schema`.

- The payload carries the whole conversation in one provider-independent
  shape: the system prompt, every turn, tool calls and tool results.
- Parts are addressed by `path`.
- The service loads whatever it needs from its own environment: API keys,
  model settings, word lists.

## Run an example

```sh
# Python (standard library only)
GUARDRAIL_SIGNING_SECRET=change-me GUARDRAIL_BLOCKED_WORDS=forbidden \
  python3 python/server.py            # listens on 127.0.0.1:8787

# Go (standard library only)
GUARDRAIL_SIGNING_SECRET=change-me GUARDRAIL_BLOCKED_WORDS=forbidden \
  go run ./go                         # listens on 127.0.0.1:8788
```

Then, on the gateway:

1. Allow the host: `GATEWAY_GUARDRAIL_WEBHOOK_HOSTS=127.0.0.1:8787`.
2. Create a profile under **Guardrails → Providers → Custom (code)**:
   - URL `http://127.0.0.1:8787/`;
   - signing secret `env.GUARDRAIL_SIGNING_SECRET`, set in the gateway's
     environment too;
   - capabilities `block`, `redact`.
3. Add a rule that selects the profile.

## Contract

**Request**

- `POST` with a JSON body.
- `X-Gateway-Signature: t=<unix>,v1=<hex hmac-sha256(secret, "<unix>.<body>")>`.
  Verify it, and refuse stale timestamps.

**Verdict**

```json
{"version": "v1", "action": "allow|detect|redact|transform|block",
 "reason": "shown to the client on block: never echo matched content",
 "spans": [{"path": "m1.p0", "start": 4, "end": 19, "entity_type": "EMAIL", "action": "redact"}],
 "replacements": [{"path": "m1.p0", "text": "whole new text (transform only)"}]}
```

- Span offsets are Unicode code points.
- Redaction strategy and mode come from the profile, not the verdict.

**When the call fails**

A timeout (the profile's `timeout`, default 5 s), a non-2xx response or an
invalid verdict is a guardrail error. The rule's `fail_closed` decides
whether the request is blocked, with code `guardrail_unavailable`, or passes.
