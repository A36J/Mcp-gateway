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

To let a model decide, also set `GUARDRAIL_LLM_MODEL`, `GUARDRAIL_LLM_KEY`
(a gateway key) and `GUARDRAIL_LLM_POLICY` for the Python example, and raise
the profile's timeout: a model call often takes longer than 5 seconds.

## Settings on the gateway

| Variable | Meaning |
| --- | --- |
| `GATEWAY_GUARDRAIL_WEBHOOK_HOSTS` | Hosts custom guardrails may call: `host` or `host:port`, comma-separated. Empty allows none |
| `GATEWAY_GUARDRAIL_ENV` | More variables that `env.NAME` may name, comma-separated; `PREFIX*` allows a prefix. Names starting with `GUARDRAIL_` always may; any other name is refused |
| `GATEWAY_GUARDRAIL_CALLBACK_URL` | Where services reach the gateway (`callback.base_url`). Default `http://127.0.0.1:<port>`; set it when the service runs in another container |
| `GATEWAY_GUARDRAIL_WEBHOOK_HEADERS` | Request headers passed on, comma-separated. Default `user-agent,accept-language,x-request-id`. Credential headers never pass |

A profile's URL, signing secret, auth value and secret parameters accept
`env.NAME`, read from the gateway's environment on each call.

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

- Tool-call arguments can only be replaced whole, as a JSON object.
- For an answer, `response` is what is checked. The conversation in `llm` is
  context: findings on it are ignored.
- An answer with several choices is sent as one call per choice.

**Calling a model through the gateway**

Send the request to `callback.base_url` with your own gateway key and the
header `x-gw-guardrail-token: <callback.token>`. The call skips guardrails, so
it can't loop, but budgets, limits and logging apply to your key as usual. It
is logged under the request being checked. The token ends with the check.

**Streamed answers**

| The profile can | What happens |
| --- | --- |
| block or transform | The answer is held, checked once at the end (`stream.state` is `final`), then released |
| only redact | Released in pieces: a `partial` call with the answer so far every `stream_eval_chars` characters, then a `final` one |
| neither (`capabilities: []`) | Passed through and checked at the end, for the logs |

Responses-API streams are checked per finished text instead.

**Order**

Regex profiles run first; if one blocks, your service isn't called. In a
`chained` rule your service gets the text as the rule's earlier profiles
redacted it. If two rules rewrite the same part differently, the request is
blocked. `evaluationMode: per_turn` has no effect on custom guardrails.

**When the call fails**

A timeout (the profile's `timeout`, default 5 s), a non-2xx response or an
invalid verdict is a guardrail error. The rule's `fail_closed` decides
whether the request is blocked, with code `guardrail_unavailable`, or passes.
Content over 16 MB always blocks: its size is the sender's choice.
