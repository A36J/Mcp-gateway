# Guardrails: API and data contract (H-6)

Scope follows decision 6: **regex profiles only**, plus rules. It's written
so an implementing agent doesn't need to reopen upstream.

Sources: upstream `fa9d850`.

| Source | Gives us |
| --- | --- |
| `transports/config.schema.json` `$defs.guardrails_config` | the config-file shape. Authoritative for field names and enums |
| `core/schemas/guardrailmetadata.go`, `core/schemas/redaction.go` | the log contract the OSS logging plugin already reads |
| `docs/enterprise/guardrails.mdx`, `guardrails/custom-regex.mdx`, `guardrails/redaction.mdx` | HTTP API examples and behaviour |
| `config.schema.json` `logs_store.object_storage_routes[].match` | guardrail outcome enums |

Upstream's OpenAPI has **no** guardrail paths, so the HTTP shapes below come
from the doc examples. Where the docs are vague or contradict each other,
this spec decides, and marks it **[G]** (gateway decision).

---

## 1. Resources

```
GuardrailRule     1 ── * RuleProfileLink (ordered) * ── 1  GuardrailProfile (provider = "regex")
GuardrailProfile  1 ── * RegexPattern  (stored inside profile.config.patterns)
```

## 2. Rule

### 2.1 Fields

Config-file and storage names are snake_case. The HTTP API uses camelCase.

| config / DB | HTTP API | Type | Req. | Default | Rules |
| --- | --- | --- | --- | --- | --- |
| `id` | `id` | int | server-assigned (config: required) | – | |
| `name` | `name` | string | yes | – | unique **[G]**, ≤255 |
| `description` | `description` | string | no | "" | |
| `enabled` | `enabled` | bool | yes | – | |
| `target` | `target` | `llm`\|`mcp` | no | `llm` | |
| `cel_expression` | `celExpression` | string | yes | – | compiled at save time against the target's variable set (§2.3); a compile error gives 400 |
| `query` | `query` | object\|null | no | null | visual builder state (`{combinator: and\|or, rules:[…]}`); stored, never evaluated |
| `apply_to` | `applyTo` | `input`\|`output`\|`both` | yes | – | for MCP: input = arguments, output = result |
| `sampling_rate` | `samplingRate` | int 0–100 | no | 100 | |
| `timeout` | `timeout` | int ≥0 | no | 60 | **[G] seconds.** The schema says seconds but the doc examples send `5000`. We treat values > 600 as milliseconds and write a warning to the log during a migration window, then reject them |
| `send_all_conversation_turns` | `sendAllConversationTurns` | bool\|null | no | null (= legacy: all) | |
| `max_turns_to_send` | `maxTurnsToSend` | int ≥0 | no | – | used only when the field above is `false`; 0 = current input only |
| `exclude_system_prompt` | `excludeSystemPrompt` | bool | no | false | llm only |
| `evaluation_mode` | `evaluationMode` | `bundled`\|`per_turn` | no | `bundled` | |
| `stream_replay_event_interval_ms` | `streamReplayEventIntervalMs` | int 0–1000 | no | 0 | |
| `output_mode` | `outputMode` | `enforce`\|`monitor` | no | `enforce` | `monitor` requires target `llm` and apply_to `output`\|`both` |
| `input_timing` | `inputTiming` | `pre_call`\|`parallel` | no | `pre_call` | `parallel` requires target `llm` and apply_to `input`\|`both`; only blocks are enforced |
| `fail_closed` | `failClosed` | bool | no | false | |
| `profile_execution_mode` | `profileExecutionMode` | `independent`\|`chained` | no | `independent` | |
| `provider_config_ids` | `selectedGuardrailProfiles` | config: int[]; API: `"<provider>:<id>"` strings | no | [] | ordered; duplicates give 400; every ID must exist and be `regex` **[G]** |
| – | `createdAt`, `updatedAt`, `createdBy` **[G]** | | read-only | | `createdBy` is used for DAC (§6) |

### 2.2 Validation errors (all 400)

Each error body has `{error:{type:"validation_error", field, message}}` **[G]**:

- Unknown CEL variable for the target, or a CEL type error.
- `monitor` or `parallel` combined with a target or apply_to that doesn't
  allow it.
- A duplicate profile reference, or a reference to an unknown or non-regex
  profile.
- `max_turns_to_send` set while `send_all_conversation_turns` isn't `false`.

### 2.3 CEL environment

| Variable | Type | Targets | Notes |
| --- | --- | --- | --- |
| `headers` | map(string,string) | both | lower-cased names; captured by the transport pre-hook |
| `virtual_key` | string | both | **ID**, not name |
| `user` | string | both | user ID |
| `team` | string | both | primary team ID (upstream compatibility) |
| `teams` | list(string) | both | |
| `business_units` | list(string) | both | |
| `customer` | string | both | |
| `units` **[G]** | list(string) | both | **every org unit the request belongs to, plus all their ancestors** (tree, decision 1) |
| `unit_types` **[G]** | map(string, list(string)) | both | `{ "department": [ids…], "division": [ids…] }` |
| `role` **[G]** | string | both | role ID |
| `model`, `provider`, `params`, `service_tier` | string, string, map, string | llm only | `service_tier` is the *requested* tier, `""` if none |
| `mcp_client`, `mcp_tool`, `mcp_arguments` | string, string, map | mcp only | |

Message content is **not** in CEL. The builder UI picks entities by name
and writes their IDs.

### 2.4 Endpoints

All of these sit under the management API and need authN plus RBAC.

| Method & path | RBAC | Body | Success |
| --- | --- | --- | --- |
| `GET /api/guardrails/rules?limit&offset&search&target&enabled` | `GuardrailRules:View` | – | `200 {count, limit, offset, rules:[Rule]}` |
| `GET /api/guardrails/rules/{id}` | `GuardrailRules:View` | – | `200 Rule` |
| `POST /api/guardrails/rules` | `GuardrailRules:Create` | Rule without `id` | `201 Rule` |
| `PUT /api/guardrails/rules/{id}` | `GuardrailRules:Update` | **full** Rule (not a patch) | `200 Rule` |
| `DELETE /api/guardrails/rules/{id}` | `GuardrailRules:Delete` | – | `204` **[G]** |
| `POST /api/guardrails/rules/test` **[G]** | `GuardrailRules:View` | `{rule, sample:{target, phase, metadata, text}}` | `200 {matched:bool, celResult, verdict, detections:[…], redacted?}` (the UI's **Test** button) |

UI compatibility: upstream's RBAC enum has both `GuardrailsConfig` and
`GuardrailRules`. **[G]** Check `GuardrailRules`, and treat
`GuardrailsConfig` as an alias, so either permission grants rule access.

Audit events:

- `guardrail_rule.created`, `.updated`, `.deleted`
- `.enabled` / `.disabled` when only `enabled` flips. A PUT that changes only
  `enabled` emits `.enabled`/`.disabled`, not `.updated`.

---

## 3. Regex profile

### 3.1 Profile fields

| config / DB | HTTP API | Type | Req. | Default |
| --- | --- | --- | --- | --- |
| `id` | `id` | int | server | – |
| `provider_name` | (path segment) | always `regex` | – | – |
| `policy_name` | `name` | string, unique per provider | yes | – |
| `enabled` | `enabled` | bool | yes | – |
| `timeout` | `config.timeout` | int seconds | no | 5 **[G]** |
| `config.patterns` | `config.patterns` | Pattern[] (§3.2), 1–500 **[G]** | yes | – |
| `config.keywords` **[G]** | `config.keywords` | Keyword[] (§3.3) | no | [] |
| `config.sampling_rate` | `config.sampling_rate` | 0–100 | no | 100 |

In list and get responses, the profile's settings are **flattened** next to
`id`, `name` and `enabled`, as upstream does. Requests nest them under
`config` again.

### 3.2 Pattern

| Field | Type | Default | Rules |
| --- | --- | --- | --- |
| `pattern` | string | – (required unless `prebuilt`) | must compile under **Go RE2** at save time; lookaround and backrefs give 400 with a hint |
| `prebuilt` **[G]** | string | – | name from the prebuilt catalogue (§3.4); mutually exclusive with `pattern` |
| `description` | string | "" | shown in the intervention reason |
| `entity_type` | string `[A-Z0-9_]{1,64}` | `description` upper-snake, else `REGEX_MATCH` | the placeholder token |
| `flags` | `""`\|`i`\|`m`\|`s`\|`im`\|`is`\|`ms`\|`ims` | "" | |
| `action` | `detect_only`\|`block`\|`redact` | `block` | |
| `redaction_strategy` | `replace`\|`mask`\|`hash` | `replace` | used only with `redact` |
| `redaction_mode` | `runtime`\|`logs_only`\|`runtime_reversible` | `runtime` | used only with `redact` |
| `allowed_values` | string[] | [] | exact, whole-match, case-insensitive; trimmed, lower-cased and de-duplicated on save |
| `streaming_holdback_chars` **[G]** | int 0–1024 | catalogue value, or 64 | tail held back on streams so a match split across chunks is still caught (LiteLLM idea) |

### 3.3 Keyword **[G]** (from LiteLLM's blocked words)

`{keyword, match: "word"|"substring", case_sensitive: false, action,
redaction_strategy, redaction_mode, entity_type: "KEYWORD"}`.

Internally this compiles to an RE2 pattern: `\b`+quoted+`\b` for `word`.

### 3.4 Prebuilt catalogue **[G]**

- `GET /api/guardrails/regex/catalogue` returns `[{name, display_name,
  category, description, pattern, streaming_holdback_chars}]`. It needs
  `GuardrailsProviders:View`.
- Seeded from LiteLLM's MIT `patterns.json` (85 entries; keep its MIT
  notice), minus or rewritten for the 8 non-RE2 entries (`03-litellm-reference.md`
  §3.2).
- The 5 upstream-doc PII template patterns (email, US phone, SSN, card-like,
  IPv4) form the **"PII Detection" template** button.
- The catalogue is data. Changes ship with releases. It is not editable
  through the API.

### 3.5 Endpoints

The path segment is the provider type. Only `regex` exists for now. Unknown
provider segments return 404.

| Method & path | RBAC | Body | Success |
| --- | --- | --- | --- |
| `GET /api/guardrails` | `GuardrailsProviders:View` | – | `200 [{name:"regex", configs:[ProfileFlat]}]` |
| `GET /api/guardrails/regex` | same | – | `200 [ProfileFlat]` |
| `POST /api/guardrails/regex` | `GuardrailsProviders:Create` | `{name, enabled, config}` | `201 ProfileFlat` |
| `PUT /api/guardrails/regex` | `GuardrailsProviders:Update` | `{id, name, enabled, config}` (id in the body, as upstream) | `200 ProfileFlat` |
| `DELETE /api/guardrails/regex` | `GuardrailsProviders:Delete` | `{id}` | `204`. **409** if any rule still references it **[G]** |
| `POST /api/guardrails/regex/test` **[G]** | `GuardrailsProviders:View` | `{config, text}` | `200 {detections:[{entity_type, start, end, action}], redacted_text}` |

Audit events: `guardrail_config.created`, `.updated`, `.deleted`. Pattern
diffs are recorded in full (patterns aren't secrets).

---

## 4. Runtime outputs

### 4.1 Block response (client-facing)

HTTP 400:

```json
{
  "type": "guardrail_intervention",
  "is_bifrost_error": false,
  "status_code": 400,
  "error": {
    "type": "guardrail_intervention",
    "code": "guardrail_unavailable",
    "message": "…"
  },
  "extra_fields": { "request_type": "chat_completion" }
}
```

- `code` is present only on a fail-closed provider failure.
- The message for a regex block: `Blocked by guardrail "<profile name>":
  <pattern description>` **[G]**. The matched text **never** appears.
- `is_bifrost_error` is a wire field and stays as-is (decision 9).
- Streams that were held end with the same error as the final event.

### 4.2 Log contract (already understood by the OSS logging plugin)

The guardrail plugin puts these on the request context. The field names are
fixed by upstream core types:

| Context key | Type | Content |
| --- | --- | --- |
| `BifrostContextKeyGuardrailMetadata` | `BifrostGuardrailMetadata` | `detections[]` and `interventions[]` (`judge_calls[]` unused: no judge in scope) |
| `BifrostContextKeyRedactionData` | `RedactionData` | `literal_replacements` and `reversible_mappings`, each `{input:{}, output:{}}` |
| `BifrostContextKeyDeferredGuardrail` | `*DeferredGuardrailResult` | monitor-mode results that finish after the response |
| `BifrostContextKeyGuardrailHeaders` | `map[string]string` | headers for CEL |

Detection and intervention entries share these fields:
`phase` (`input`, `output`, `mcp-input`, `mcp-output`), `rule_id`,
`rule_name`, `profile_id`, `guardrail_name`, `guardrail_provider` =
`"regex"`, `reason`, `assessments` (entity types only, **never matched
text**).

Detections also have:

- `action`: `detect`, `block`, `redact`, or `transform`
- `enforced`: `false` for monitor mode

Log outcome values for filtering and routing: `blocked`, `detected`,
`redacted`, `transformed`.

### 4.3 Reveal

- **Placeholders:** `[ENTITY-n]` in reversible modes, numbered per phase.
- **Strategies (non-reversible runtime mode):** `[ENTITY]`, `[ENTITY:****]`,
  or `[ENTITY:<16-hex sha256 prefix>]`.
- The log detail response includes `redaction_mapping:{input:{}, output:{}}`
  **only** for callers with `Logs:Reveal` (or `MCPLogs:Reveal` for MCP logs)
  **and** the row visible under DAC. It's sent with `Cache-Control:
  no-store`, and the mapping is encrypted at rest when an encryption key is
  set.
- **[G]** Every reveal writes an audit event, `log.redaction_revealed`, at
  severity `high`.
- No mapping is stored when content logging is off.

---

## 5. Runtime algorithm (one phase)

1. Select the enabled rules whose `target` matches and whose `apply_to`
   covers this phase.
2. Evaluate each rule's CEL; skip it if false. Apply sampling with a
   per-request random draw.
3. Run the matched rules **in parallel**. Within a rule, run its profiles in
   order:
   - A `block` stops the rule.
   - A timeout or error fails open, unless `fail_closed` is set; then the
     rule blocks with `guardrail_unavailable`.
   - In `chained` mode, each profile sees the text as the earlier profiles
     redacted it.
4. Regex profile evaluation:
   - Run every pattern over each text block.
   - Drop matches equal to an `allowed_values` entry.
   - Merge overlapping spans; the strongest action wins: block >
     redact > detect.
   - Return the verdict and the spans.
5. Combine the rules:
   - If any rule blocked, return the intervention.
   - Otherwise apply redaction spans per mode: runtime rewrites the payload
     and the logs; `logs_only` rewrites only the logs; reversible modes
     store mappings.
6. Streaming output:
   - If no matched rule can block or redact at runtime, pass chunks through
     and evaluate the accumulated text at the end (for logs).
   - If any can **block**, hold the whole stream, then replay it at the
     largest `stream_replay_event_interval_ms`.
   - If they can only **redact**, release text as it's scanned, minus the
     `streaming_holdback_chars` tail.
7. MCP target: the same flow over the parsed tool arguments (input) and
   text-bearing results (output).

## 6. DAC and visibility (ties into decision 1)

- Guardrail rules and profiles are a **shared library**:
  - Rows with no owner (`created_by` NULL) are visible to everyone with
    View.
  - Owned rows follow the role's scope for `GuardrailsConfig`, the same as
    upstream ("created by, or shared with, people they can see").
- Enforcement always runs **every** enabled rule, whatever the DAC scope.
  DAC only limits who can *see and edit* rules.
