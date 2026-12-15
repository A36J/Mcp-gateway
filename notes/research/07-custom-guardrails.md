# Custom code guardrails (decision 15)

**Requirement (user, 2026-12-16):** "I should be able to define custom
guardrails using code, with env loading (I might define LLM-based
guardrails on my own), so the full conversation state must be present, in a
structure independent of the model provider."

**How decided:** the user was offline, so a fresh Opus subagent with no
conversation context designed this (decision 13 working rule). The session
adopted its recommendation unchanged. Sources it relied on:

- `docs/plugins/writing-go-plugin.mdx` and `writing-wasm-plugin.mdx`
- `core/schemas/plugin.go`, `chatcompletions.go`, `mux.go:1542`,
  `guardrailmetadata.go:58`, `secretvar.go`
- `transports/bifrost-http/integrations/anthropic.go:140` and `genai.go:188`
- `framework/plugins/urlallowlist.go`, `framework/envutils/utils.go`
- LiteLLM MIT `generic_guardrail_api` (nothing under `litellm/enterprise/`)

## 1. Recommendation

- **A new profile type, `webhook`**, shown in the UI as "Custom (code)". It
  calls an operator-run HTTP service with a stable, versioned JSON contract,
  **`guardrail.v1`**, owned by the gateway.
- **Regex and webhook profiles share one internal Go `Evaluator` interface**
  over the same v1 structs. A fork maintainer can compile a Go evaluator in
  and get the same input. This is an internal seam only.
- **Rejected options:**
  - **Native `.so` plugins:** they need the exact same Go and module
    versions, need CGO, have no isolation, and a crash kills the gateway.
  - **WASM:** deprecated upstream, with no host callbacks or network, so it
    can't call an LLM.
  - **An embedded script sandbox:** it locks users into one language and
    leaves us maintaining a sandbox.
- **Why HTTP fits:**
  - any language;
  - process isolation;
  - the service loads its own environment ("env loading");
  - LLM calls are natural;
  - it matches upstream's stated direction for cross-language extensions;
  - it runs as a compose sidecar reached over loopback, at under 1 ms of
    overhead.

## 2. Mechanism

- For a `webhook` profile, the P4 plugin sends `POST {url}` with the v1
  payload.
- **Signing:** `X-Gateway-Signature: t=<unix>,v1=<hmac-sha256(secret, t.body)>`.
- **Limits:** request body ≤ 4 MiB, response body ≤ 1 MiB, 0 retries by
  default.
- **Allowed hosts:** `GATEWAY_GUARDRAIL_WEBHOOK_HOSTS`. An empty list allows
  nothing. This copies the pattern of upstream's
  `framework/plugins/urlallowlist.go`.
- **Test endpoint:** `POST /api/guardrails/webhook/test` sends a sample
  payload and returns the parsed verdict.

## 3. Conversation schema `guardrail.v1` (provider-independent)

**Our own schema**, not upstream's types. Upstream's chat types carry
provider-specific fields and custom marshallers, they change with every
upstream merge, and requests arrive in two shapes (Anthropic and Gemini
become `ResponsesRequest`, OpenAI chat becomes `ChatRequest`).

**Build path:** upstream normalisation, then
`ResponsesRequest.ToChatRequest()`, then our mapper to v1. Passthrough
routes are out of scope.

**Top-level fields:**

- `version`
- `phase`: `input|output|mcp-input|mcp-output`
- `request_id`
- `rule{id,name}`
- `profile{id,name,params}`
- `mode`: `enforce|monitor`
- `identity`: `user_id`, `virtual_key_id`, `team_ids[]`,
  `business_unit_ids[]`, `customer_id`, `role_id`, each with a display name
- `headers`: allowlisted and lower-cased
- `llm`:
  - `provider`, `model`, `request_type`
  - `params` (a map: temperature, max_tokens, tool_choice,
    response_format, …)
  - `system`: parts. Omitted when `exclude_system_prompt` is set
  - `tools[]`: `{name, description, parameters_schema}`
  - `messages[]`: `{index, role: system|user|assistant|tool, name?, parts[]}`.
    Trimmed by `send_all_conversation_turns` / `max_turns_to_send`
- `response` (output phase only): `{message{parts[]}, finish_reason, usage}`
- `stream` (streamed output only): `{state: partial|final, seq, released_chars}`.
  `message` holds the accumulated assistant text so far
- `mcp`: `{client, tool, arguments(object), result{parts[], is_error}}`
- `callback`: `{base_url, token, expires_at}` (see §6)

**Parts.** Every part has `{path:"m3.p0", type}`. The `path` is the anchor
for spans and replacements. Types:

- `text`, `refusal`
- `reasoning`: sent only with `include_reasoning`
- `image`, `file`, `audio`: `{media_type, url?, sha256, size, data?}`. The
  base64 `data` is sent only with `include_media`
- `tool_call`: `{id, name, arguments(object)}`
- `tool_result`: `{tool_call_id, parts[], is_error}`

**Offsets** are Unicode code points. The schema is published as JSON Schema
at `GET /api/guardrails/webhook/schema`.

## 4. Verdict contract

```json
{"version":"v1","action":"allow|detect|redact|transform|block",
 "reason":"≤200 chars","entity_types":["…"],
 "spans":[{"path":"m3.p0","start":4,"end":19,"entity_type":"EMAIL","action":"redact|detect|block"}],
 "replacements":[{"path":"m3.p0","text":"…"}],
 "usage":{"provider":"…","model":"…","prompt_tokens":0,"completion_tokens":0,"usage_units":{},"estimated_cost":0},
 "metadata":{}}
```

**How each action is applied:**

- **Spans** go into the same span-merge and redaction engine as regex
  (05 §5 step 4): block > redact > detect.
  - Strategy and mode come from the **profile config, not the verdict**.
- **`transform`** replaces whole parts.
  - It runs only in runtime mode and is logged as `transform` /
    `transformed`.
  - It can't add or remove parts or messages, or change roles.
  - `tool_call` arguments must still parse as JSON objects.
- **`block`** returns the existing `guardrail_intervention` 400 error.

**Composition with the existing rule settings:**

- **Ordering and chained mode** are unchanged. Chained mode sees text
  already redacted by earlier profiles, never the originals.
- **Monitor mode:** the verdict is recorded with `enforced:false`.
- **Errors:** timeout, non-2xx, a bad signature, or an invalid or
  schema-violating verdict follow the rule's `fail_closed`
  (`guardrail_unavailable`).
- **Timeouts:** the profile `timeout` (default 5 s) is capped by the rule
  `timeout`.

**Streaming** follows the profile's declared `capabilities` (a subset of
`[block, redact, transform]`):

- If it can block or transform: hold the whole stream, then make one `final`
  call.
- If it can only redact: make a `partial` call every `stream_eval_chars`
  (default 512), with `streaming_holdback_chars` held back, then a `final`
  call.
- If it can only detect: pass chunks through, then make one `final` call for
  the logs.

## 5. Config and env

- **Profile config:**
  - `url` (`SecretVar`)
  - `params`: a non-secret JSON object sent verbatim in `profile.params`
  - `secret_params`: `map[string]SecretVar`, also sent in `profile.params`
  - `auth{header, value: SecretVar}`
  - `signing_secret` (`SecretVar`)
  - `capabilities`, `include_media`, `include_reasoning`,
    `stream_eval_chars`, `redaction_strategy`, `redaction_mode`, `timeout`
- **Env resolution:** `env.VAR` resolves through upstream's
  `schemas.SecretVar` and `framework/envutils`. v1 accepts `env.`
  references and literals; `vault.` is rejected.
- **Storage:** the stored form is the reference. Literals are encrypted at
  rest with `framework/encrypt` when a key is set.
- **Responses and audit:** API responses use `FullyRedacted()`. Audit diffs
  show the reference, or `"<changed>"` for a literal, never the value.
- The service also reads its own environment for anything it doesn't need
  to share with the gateway.

## 6. LLM-based custom guardrails

- The service calls the gateway's OpenAI-compatible endpoint with its own
  dedicated virtual key, plus `x-gw-guardrail-token: <callback.token>`.
- **The token:**
  - It's an HMAC over `request_id`, `profile_id` and expiry.
  - It expires with the profile timeout.
  - It lives in process memory only, which is fine for the single v1 server.
- **A valid token skips guardrail evaluation only.** Governance, budgets and
  logging still run, so there's no recursion. Don't use upstream's
  `BifrostContextKeySkipPluginPipeline`: it would also skip governance and
  logging.
- **The callback is linked to the parent request:**
  - It's set as the parent request via `BifrostContextKeyParentRequestID`.
  - Its measured usage is appended to the parent as a
    `BifrostGuardrailJudgeCall`.
  - **Cost** goes to the guardrail virtual key's budget.
- **If the service calls a provider directly:** its self-reported `usage` is
  display-only.
- **Latency:** the profile call's duration is logged per detection.

## 7. Security

**The service sees only the payload:**

- content, limited by the rule's turn settings;
- identity IDs and names;
- headers from an allowlist. These never include `authorization`,
  `x-api-key`, `x-bf-vk`, cookies or key headers.

**It never gets:** provider keys, virtual key secrets, database access,
reversible redaction mappings, or reveal rights.

**It cannot:** change the model, params or routing; add messages; or set
strategy or mode.

**Who can create webhook profiles:** only holders of
`GuardrailsProviders:Create`. The host allowlist limits the server-side
request forgery (SSRF) risk.

**Logs and audit:** payloads are never logged. Verdict `metadata` is capped
at 4 KiB. The `reason` reaches the client, which the docs must warn about.
Every profile change is audited.

## 8. Spec and data-model changes

**05 spec:**

- `provider` is `regex|webhook`, and rules may reference both.
- New sections: webhook profile fields; the endpoints
  `/api/guardrails/webhook` (GET/POST/PUT/DELETE/test/schema) with the same
  RBAC as regex.
- `judge_calls[]` is now used.
- The verdict mapping, and streaming that follows `capabilities`.

**06 data model §7:**

- `gw_guardrail_profiles.provider_name` is checked to be `regex` or
  `webhook`.
- Add a `secrets jsonb` column (references or encrypted literals), kept
  apart from `config`.
- No new tables: callback tokens live in memory.

## 9. Plan placement

- **P4 step 3:** build the guardrail plugin around the `Evaluator`
  interface and the v1 structs from day one. Regex is the first
  implementation.
- **New P4b, after P4 is verified:**
  1. The v1 schema, a JSON Schema file and golden fixtures (chat,
     Anthropic, Gemini, Responses, MCP, stream).
  2. The webhook evaluator, signing and the host allowlist.
  3. The callback token and judge-call attribution.
  4. API, UI and the test endpoint.
  5. Example services in Python and Go under `gateway/examples/`.
- **P4b verification:** conformance fixtures, fail-closed and timeout
  cases, the streaming partial and final calls, a recursion test, and
  secret redaction in API responses and audit.

## 10. Open risks

- Converting Responses input to chat can drop some item types. The fixtures
  must pin what's dropped.
- Holding the whole stream for block-capable profiles adds time to first
  token.
- Who pays for judge calls is a product choice. The default is the
  guardrail key.
- There's no circuit breaker in v1, so a slow service makes every request
  wait up to its timeout.
- Callback tokens only work within one process, which is fine for v1.
- Users wanting in-process code without running a service get it only
  through a compiled-in Go evaluator, which needs a fork rebuild.
