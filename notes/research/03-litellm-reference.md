# LiteLLM as a reference: access groups and regex guardrails

Source: `github.com/BerriAI/litellm` at
`b8de3d1474db57d36b2cf0e43b79af6f20cf1503` (2026-12-15), shallow clone.

## 1. Licence boundary (read before opening any file)

The root `LICENSE` says:

- Everything **outside** `litellm/enterprise/` is **MIT**.
- `litellm/enterprise/` is under the **BerriAI Enterprise License**:
  production use needs a paid subscription. It contains `enterprise_hooks`,
  `enterprise_ui` and `litellm_enterprise`.

**Rules:**

- Don't open, read or reuse anything under `litellm/enterprise/`.
- MIT code may be read, and even copied with the MIT notice kept. But the
  gateway is Go and LiteLLM is Python, so we use it as a **reference for
  behaviour and data**, not as code to port line by line.
- Some MIT files still gate features at runtime behind `premium_user`, e.g.
  `proxy/management_helpers/customer_hierarchy.py`. The MIT licence still
  applies to the code. The gating only tells us what LiteLLM *sells*; it
  doesn't restrict us.

Files referenced below were checked to be outside `litellm/enterprise/`.

## 2. Access groups (reference for decision 2: access profiles)

### 2.1 Data model

Defined in `litellm/proxy/schema.prisma` as `LiteLLM_AccessGroupTable`.

An access group is a **named bundle of resources**:

- `access_group_id`, `access_group_name` (unique), `description`
- Resources, one explicit array per type:
  - `access_model_names[]`
  - `access_mcp_server_ids[]` plus `mcp_tool_permissions` (JSON, per-server
    tool lists)
  - `access_agent_ids[]`
  - `access_skill_names[]`
  - `access_vector_store_ids[]`
- Who it's assigned to: `assigned_team_ids[]` and `assigned_key_ids[]`. The
  reverse side is `access_group_ids[]` on `LiteLLM_TeamTable` and
  `LiteLLM_VerificationToken` (keys). Sync helpers are
  `management_helpers/access_group_team_sync.py` and `…_key_sync.py`.
- `created_by` / `updated_by` and timestamps.

**There are no budgets on the group itself.** LiteLLM keeps budgets in a
separate `LiteLLM_BudgetTable`, referenced by `budget_id` from organizations,
teams, team memberships (a per-member budget inside a team), keys and
projects. There is a separate idea of a "model access group budget" in
`auth/auth_checks.py`: `get_model_access_group_budgets_batch` and
`stamp_matched_model_access_groups`.

### 2.2 Resolution (from `auth/auth_checks.py`)

- `get_models_from_access_groups`, `get_mcp_server_ids_from_access_groups`,
  `get_agent_ids_from_access_groups` and
  `get_skill_names_from_access_groups` take the **union** of resources over
  every group the key or team holds. This is the same rule as upstream's
  "access adds up".
- `key_access_group_grants_model` and
  `get_authorized_resources_from_key_access_groups` handle key-level groups.

### 2.3 Rule-based assignment from identity (`auth/access_group_rules.py`)

- A rule has the shape `{attribute, contains | equals, access_group}`, with
  exactly one operator.
- `attribute` is a dotted path whose root must be a **trusted** field:
  `jwt_claims`, `user_id` or `user_role`. Admin- or IdP-controlled fields
  only, never request input. This is a good safety rule to copy.
- `contains` matches scalar members of a list claim. `equals` matches a
  scalar claim.
- Rules are evaluated with an in-memory Casbin enforcer. Policy subject:
  `(operator, claim, value)`; object: the access group.

This is equivalent to upstream's `attributeAccessProfileMappings`.

### 2.4 LiteLLM's surrounding model, for comparison

- Hierarchy: **Organization → Team → (member) User**, plus `Project` under a
  team and `Customer` (end user).
- Teams have `organization_id` and `members_with_roles`, so **per-team member
  roles exist**. Upstream has none.
- Roles are a fixed enum: `proxy_admin`, `proxy_admin_viewer`, `org_admin`,
  `internal_user`, `internal_user_viewer`, plus team-member roles. There are
  no custom roles and no permission catalogue.
- `ObjectPermissionTable` holds per-object MCP, agent and model permissions.
- Management API: `/v1/access_group` and `/v1/access_group/{access_group_id}`
  (`management_endpoints/access_group_endpoints.py`).

### 2.5 What the gateway should take from each

| Aspect | Upstream access profiles | LiteLLM access groups | **Gateway proposal** |
| --- | --- | --- | --- |
| What it bundles | providers and models, budgets, rate limits, MCP, relays | models, MCP servers and tools, agents, skills, vector stores | Upstream's set plus LiteLLM's explicit per-resource-type arrays |
| Budgets | inside the profile; copied per user, or one shared copy per group | separate budget table | Separate budget rows. The profile names *budget templates*, and each holder gets its own instance (per user) or a shared one (per org unit). That gives both semantics |
| Assigned to | users (manual, role, IdP rule), org groups | teams, keys | users (manual, role, IdP rule), org units (any type), keys |
| Composition | access is the union; one personal profile pays; every group profile is charged | union | union. Charging follows upstream's rules, extended to the org tree (each ancestor unit counted once) |
| IdP rules | `{attribute, value, accessProfile}` | `{attribute, contains/equals, access_group}`, trusted roots only | LiteLLM's operator form plus its trusted-root check |
| Locking | keys whose owner holds a profile are locked; `CreateStandalone` permission | none | upstream's locking |
| Versioning, propagation | snapshots, "save and propagate" selected fields, keep usage | none | upstream's, phase 2+ |

## 3. Regex guardrail (reference for decision 6)

The module is `litellm/proxy/guardrails/guardrail_hooks/litellm_content_filter/`.
It's MIT, and there's **no `premium_user` gating** in it (checked with grep).

### 3.1 Behaviour

- Class `ContentFilterGuardrail(CustomGuardrail)`, 2.4k lines.
- Actions: `BLOCK` (reject) or `MASK` (replace). This maps to our `block` and
  `redact`. We add `detect_only`, from upstream.
- Mask format: `[{PATTERN_NAME}_REDACTED]` for patterns and
  `[KEYWORD_REDACTED]` for keywords. Both are configurable
  (`pattern_redaction_format`, `keyword_redaction_tag`).
- Pattern config (`types/guardrails.py`, `ContentFilterPattern`):
  `pattern_type: prebuilt|regex`, `pattern_name` (prebuilt) or `pattern`
  (custom), `name`, `action`.
- Blocked words are keywords with their own action and description.
  **Categories** are loaded from `proxy/guardrails/content_filter_data/
  categories` and `policy_templates`, with `default_action` and severity;
  some are "conditional" categories.
- Streaming: `async_post_call_streaming_iterator_hook` with per-pattern
  `streaming_holdback_chars`, which holds back the tail so a match split
  across chunks is still caught. We should copy this idea for redaction on
  streams.
- The code warns that `during_call` mode with MASK is unstable. Mask in
  `pre_call` only. This matches upstream: `parallel` input timing enforces
  only blocks.
- Overlapping redaction spans are merged (`_merge_redaction_spans`).
- Benchmarks and evals live in `guardrail_benchmarks/` (JSONL datasets).
  They're useful as test data and are MIT.

### 3.2 Prebuilt pattern catalogue (`patterns.json`, 85 entries)

Each entry has `{name, display_name, pattern, category, description,
streaming_holdback_chars?}`. Groups:

- **PII (US/global):** `us_ssn`, `us_ssn_no_dash`, `email`, `us_phone`,
  `ipv4`, `ipv6`, `url`, `street_address`
- **Cards:** `visa`, `mastercard`, `amex`, `discover`, `credit_card`
- **Secrets:** `aws_access_key`, `aws_secret_key`, `github_token`,
  `slack_token`, `generic_api_key`, `openai_api_key`, `anthropic_api_key`,
  `gemini_api_key`. These cover the "secrets" use case without a separate
  provider.
- **Passports:** US, UK, DE, FR, NL, CA, IN, AU, CN, JP, SG,
  `eu_passport_generic`
- **Country IDs:**
  - BR: CPF, CNPJ, RG, CEP, phones
  - AU: TFN, ABN, Medicare
  - FR: NIR, phone, postal code
  - NL: BSN
  - SG: NRIC, UEN, phone, postal code, bank account
  - CA: SIN, OHIP, Ontario driver's licence, immigration document
  - UAE: Emirates ID, phone
  - Other: `iban`, `eu_iban_enhanced`, `eu_vat`
- **Travel:** `airline_pnr`, `flight_number`, `skywards_number`
- **Keyword-style content categories:** discrimination (gender, race,
  religion, age, disability, marital status, military, public assistance),
  weapons, explosives, violence, terrorism, self-harm, illegal activities,
  harassment

**RE2 caveat (the gateway is Go, using `regexp`/RE2):** 8 patterns use
look-around or backreferences, which RE2 doesn't support:
`us_ssn_no_dash`, `openai_api_key`, `anthropic_api_key`, `gemini_api_key`,
`ipv6`, `fr_phone`, `uae_phone`, `sg_phone`. Each needs an RE2 rewrite (with
the boundary check moved into code), or must be dropped. The other 77 need a
compile test under RE2 at build time.

If we ship the catalogue, keep the MIT copyright notice ("Copyright (c) 2023
Berri AI") in our third-party notices.

### 3.3 Gateway guardrail scope after decision 6

| Area | In scope |
| --- | --- |
| **Rules** | upstream's model: `target llm|mcp`, CEL over request metadata including org-unit IDs, `apply_to input|output|both`, `sampling_rate`, `timeout`, `fail_closed`, `output_mode enforce|monitor`, ordered profiles, `chained` mode |
| **Profiles** | `regex` only. Patterns are custom or prebuilt (from the catalogue above). Per-pattern fields: `action detect_only|block|redact`, `redaction_strategy replace|mask|hash`, `redaction_mode runtime|logs_only|runtime_reversible`, `allowed_values`, `flags` |
| **Also** | keyword lists (LiteLLM blocked words); streaming holdback; `Logs:Reveal` for reversible placeholders |
| **Out of scope** | external providers, the LLM judge, the Gitleaks-based secrets provider |
