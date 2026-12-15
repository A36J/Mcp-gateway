# Data model (H-7)

The logical schema for the gateway's enterprise layer: identity, org hierarchy,
RBAC/DAC, access profiles, audit, and guardrails. It follows decisions 1
(upstream's fixed hierarchy, revised), 2 (profiles), 4 (single server, Postgres), 5 (OIDC and Keycloak),
6 (regex guardrails), 9 (keep wire identifiers) and 10 (no SCIM).

This is a design document. Column types are logical; implementing agents
pick exact SQL types and write the migrations.

---

## 0. Principles

1. **Add-only.** Every new table has the prefix `gw_`. Upstream tables
   (`governance_*`, `logs`, …) are **not altered**. Where upstream needs to
   see our data, we either:
   - use upstream's own tables for teams and customers, written through its
     store API, and add only sidecar tables for what they can't hold; or
   - answer through upstream's resolver hooks (`ExternalQuotaBudgetResolver`,
     `VirtualKeyAssigneeResolver`, `VirtualKeyBusinessUnitResolver`, …).
2. **Two databases, as upstream:**
   - The **config store** (Postgres) holds every `gw_*` table except audit
     events.
   - The **log store** (Postgres) holds `gw_audit_events`.
   - v1 supports Postgres only (decision 4). SQLite is out.
3. **IDs** are UUID strings, matching upstream's `varchar(255)` string IDs,
   so our rows can reference upstream rows directly. Every table has `created_at` and
   `updated_at`. Every user-editable table has `created_by` (user ID,
   nullable), which DAC uses.
4. **Source tracking.** Anything identity can grant (role, membership,
   profile) records **where it came from**. Syncs only change rows from
   their own source.
5. **Caches** (principal, group sets, compiled CEL, profile instances) are
   in-process and invalidated on write. No gossip (decision 4).

---

## 1. Identity (OIDC and Keycloak, no SCIM)

### `gw_identity_providers`

At most one enabled provider in v1.

| Column | Notes |
| --- | --- |
| `id`, `name` | |
| `type` | `generic` \| `keycloak` |
| `enabled` | |
| `issuer_url` | generic. Keycloak derives it from `server_url` + `realm` |
| `server_url`, `realm` | Keycloak only |
| `client_id`, `client_secret_enc` | secret encrypted at rest (upstream `framework/encrypt`) |
| `audience`, `scopes` | default `openid profile email offline_access` |
| `token_source` | `id_token` \| `access_token`. Keycloak defaults to `access_token` because realm roles are there |
| `user_id_claim` (default `sub`), `email_claim`, `name_claim` | |
| `role_resolution` | `highest_permission_count` \| `order` |
| `min_session_duration` | default 30m, range 5m–7d |
| `trusted_networks` | jsonb list of `{cidr, description}` for private IdPs |

### `gw_idp_mapping_rules`

One table for all rule kinds.

| Column | Notes |
| --- | --- |
| `id`, `provider_id` | |
| `kind` | `role` \| `team` \| `business_unit` \| `access_profile` |
| `position` | list order: it breaks role ties and drives the `order` strategy |
| `attribute` | dotted claim path, e.g. `realm_access.roles` or `groups` |
| `operator` | `equals` \| `contains` \| `any` (`any` = upstream's `"*"`). Operators come from LiteLLM; `any` matches only when the attribute is present |
| `value` | |
| `target_role_id` | for `role` rules |
| `target_team_name` / `target_business_unit_name` | for `team` and `business_unit` rules. A missing team or BU is auto-created. Customers are never targets |
| `target_profile_id` | for `access_profile` rules |

**Trusted roots** (from LiteLLM): `attribute` must start at a claim taken
from the validated token, never at request input.

### `gw_users`

| Column | Notes |
| --- | --- |
| `id`, `email` (unique, case-insensitive), `name` | |
| `role_id` | nullable. A user with no role can't sign in |
| `role_source` | `idp` \| `manual` |
| `status` | `active` \| `disabled` |
| `is_service_account` | |
| `is_local_admin` | the break-glass password account; bypasses RBAC |
| `disable_content_logging` | tri-state, as upstream |
| `last_login_at` | |

### `gw_user_identities`

Columns: `user_id`, `provider_id`, `subject`. Unique `(provider_id,
subject)`.

### `gw_user_attributes`

The attribute memory.

| Column | Notes |
| --- | --- |
| `user_id`, `provider_id` | |
| `attributes` | jsonb: the last value seen for every claim path the rules read |
| `updated_at`, `updated_from` | `signin` \| `refresh` \| `reconcile` |

**Merge rule:** a token that omits an attribute keeps the stored value. A
token that includes it, even empty, replaces it.

### `gw_sessions`

| Column | Notes |
| --- | --- |
| `id` | the hash of the cookie value is stored, never the raw value |
| `user_id` | |
| `refresh_token_enc`, `id_token_expires_at` | |
| `expires_at`, `last_seen_at` | |
| `view_as_user_id` | nullable. A view-as tab is a separate session row; reads only |
| `user_agent`, `ip` | `ip` is omitted when `omit_ip_addresses` is set |

### `gw_api_keys`

Admin API keys, upstream prefix `bfst-` (decision 9).

| Column | Notes |
| --- | --- |
| `id`, `name` | |
| `key_hash`, `key_prefix` | |
| `owner_user_id` | |
| `scopes` | jsonb; optional narrowing below the owner's role |
| `expires_at`, `last_used_at`, `revoked_at` | |

### `gw_signin_refusals`

For the "Sign-in refused" notice, rate-limited to one per user, per reason,
per hour. Columns: `user_id` or `subject`, `reason`, `last_notified_at`,
`count`.

**Not in v1** (decision 10): SCIM tokens, SCIM resources, directory sync
state.

---

## 2. Org hierarchy: upstream's fixed model (decision 1, revised)

Exactly upstream's model: **Customer**, **Business unit**, **Team**, plus
users. You can create any number of each. They cannot nest, and you can't
add a level.

| Entity | Belongs to | Members | Can own keys | Access profile |
| --- | --- | --- | --- | --- |
| Customer | – | teams and BUs (many-to-many) | yes | one |
| Business unit | any number of customers | users | yes | one |
| Team | any number of customers | users | yes | one |
| User | any number of teams and BUs | – | yes | several |

- Users reach customers **only through** their teams and BUs.
- **Customers are never synced** from the IdP. Teams and BUs can be, and IdP
  rules auto-create missing ones.

### Storage (add-only)

| Entity | Where it lives |
| --- | --- |
| Team | upstream `governance_teams`, written through upstream's store API |
| Customer | upstream `governance_customers`, written through upstream's store API |
| Business unit | **`gw_business_units`** (upstream has no BU table; see below) |

**`gw_business_units`**:

| Column | Notes |
| --- | --- |
| `id`, `name` | `name` is unique and **immutable** (upstream) |
| `rate_limit_id` | nullable, points at an upstream `governance_rate_limits` row. These are legacy limits; BU legacy budgets are upstream `governance_budgets` rows with `business_unit_id` set, which that table already has |
| `calendar_aligned` | |
| `disable_content_logging` | tri-state |
| `source` | `manual` \| `idp` \| `config` |
| `config_hash` | |
| `created_by` | |

**Customer links** (many-to-many, which upstream's single
`governance_teams.customer_id` can't hold):

- **`gw_team_customers`**: `team_id`, `customer_id`, `created_by`. Primary
  key is the pair.
  - Upstream's `governance_teams.customer_id` is kept equal to the
    **first** linked customer, so OSS read paths stay correct.
  - config.json's team `customer_id` creates the first link, as upstream.
- **`gw_business_unit_customers`**: `business_unit_id`, `customer_id`,
  `created_by`. Primary key is the pair.

**Memberships** (no per-member roles, as upstream):

- **`gw_team_members`**: `team_id`, `user_id`, `source`, `mapping_rule_id`,
  `created_by`. Primary key `(team_id, user_id)`.
- **`gw_business_unit_members`**: same columns, keyed by `business_unit_id`.
- `source` is `manual` or `claims`. SCIM sources are reserved for later.
- **Takeover:** if the IdP grants a membership that already exists as
  `manual`, the IdP takes it over: the row becomes `claims` and follows the
  IdP from then on, including removal.

**Group access profile**, one per group:

- **`gw_group_access_profiles`**: `group_kind` (`team` \| `business_unit` \|
  `customer`), `group_id`, `profile_id`. Primary key
  `(group_kind, group_id)`.
- This is a sidecar because upstream's `access_profile` field on teams and
  customers exists only in the config file and isn't stored.
- A group has **either** a profile **or** legacy budgets and a rate limit,
  never both. Upstream's governance plugin asks a registered check before
  it writes limits; we register that check.

### Deletion (upstream rules)

| Deleted | Effect |
| --- | --- |
| **Team** | memberships, customer links, profile attachment, budgets, rate limit and alert rules are removed. Keys are kept but unowned |
| **Business unit** | same as a team |
| **Customer** | profile attachment, budgets, rate limit and alert rules are removed. Its teams and BUs are **unlinked, not deleted**. Keys are kept but unowned |

---

## 3. RBAC and DAC

### `gw_permissions`

Seeded from code, read-only. Columns: `id`, `resource`, `operation`,
`description`. Unique `(resource, operation)`.

- **Resources:** the 55 values of the UI `RbacResource` enum.
- **Operations:** `View`, `Create`, `Update`, `Delete`, `Download`,
  `Reveal`, `CreateStandalone`, `ViewAs`.

### `gw_roles`

| Column | Notes |
| --- | --- |
| `id`, `name` (unique), `description` | |
| `is_system` | Admin, Developer and Viewer can't be deleted |
| `dac` | one of `own-data`, `team-data`, `business-unit-data`, `customer-data`, `all-data` |

### Other RBAC tables

- `gw_role_permissions`: `role_id`, `permission_id`. Primary key is the
  pair.
- `gw_role_dac_overrides`: `role_id`, `resource`, `dac` (the `entity_dac`
  map). Primary key `(role_id, resource)`.
- `gw_role_profile_links`: `role_id`, `profile_id`, `default_for_new_users`.

### DAC: upstream's exact semantics

The five values are **separate scopes, not a ladder**. Every scope includes
the person's own data. A person in several groups sees all of them
combined.

| Scope | Visible groups G(p) for person p |
| --- | --- |
| `own-data` | none: only p's own rows |
| `team-data` | the teams p is a member of |
| `business-unit-data` | the BUs p is a member of |
| `customer-data` | C = the customers linked to p's teams and BUs; G = C ∪ every team and BU linked to any customer in C |
| `all-data` | everything, including rows with no owner |

For the per-resource table of what each scope shows (users, keys, logs,
audit, prompts and so on), use upstream's matrix (01 §6.2) as-is.

**Machine credentials** (upstream table):

| Credential | Scoped as |
| --- | --- |
| A user's key | that user's principal; if unassigned, its creator's |
| Team-owned key | `team-data` over **that team only** |
| BU-owned key | `business-unit-data` over that BU |
| Customer-owned key | `customer-data` over that customer |
| Key with no owner | unscoped |
| API key | its owner |
| IdP JWT | that user |

**Rows with no owner:**

- Prompts, API keys, guardrails, access profiles and projects with no owner
  are visible to everyone.
- Keys, users, groups, logs and audit rows with no owner are visible only to
  `all-data`.
- Users in no group are visible only to themselves and to `all-data`.

**Resolution** runs at authentication time, giving a `Principal`:
`{user_id, role_id, perms bitset, dac per resource → team IDs, BU IDs,
customer IDs, and the user IDs of members of those groups}`. It's cached per
user and dropped on membership, link, role or role-DAC change.

---

## 4. Access profiles (decision 2)

The shape follows upstream's OpenAPI `AccessProfile`. Resource arrays come
from LiteLLM's access groups.

### `gw_access_profiles`

| Column | Notes |
| --- | --- |
| `id`, `name` (unique), `description` | |
| `is_active` | |
| `version` | |
| `tags` | jsonb |
| `allow_all_providers` | |
| `calendar_aligned` | |
| `disable_content_logging` | tri-state |
| `auto_rotation_interval`, `next_rotation_at`, `last_rotation_at` | |
| `created_by` | |

### Child tables of a profile

- **`gw_access_profile_versions`:** `id`, `profile_id`, `version`, `name`,
  `snapshot` (jsonb, the full profile), `changed_by`, `created_at`.
- **`gw_profile_provider_configs`:** `id`, `profile_id`, `provider_name`,
  `all_models_allowed`, `allowed_models` (jsonb).
- **`gw_profile_resources`:** `profile_id`, `resource_type`, `resource_ref`,
  `tools` (jsonb, nullable).
  - `resource_type` ∈ `mcp_server`, `virtual_mcp`, `mcp_tool_group`,
    `relay`, `agent`, `skill`, `vector_store`.
  - `tools` holds per-server tool lists and relay routes (`["*"]` = all).
  - Tool overrides: `resource_type = mcp_tool_override` with
    `tools = {include:[…] | exclude:[…]}`. Granting a whole server and
    excluding tools on it is rejected, as upstream.
- **`gw_budget_templates`:** `id`, `profile_id`, `provider_config_id` (null
  = global), `model` (null = all), `max_limit`, `reset_duration` (`1h`,
  `1d`, `1w`, `1M`, `1Q`, `1Y`), `reset_config` (jsonb:
  `quarter_start_month`).
- **`gw_rate_limit_templates`:** `id`, `profile_id`, `provider_config_id`
  (null = global), `token_max_limit`, `token_reset_duration`,
  `request_max_limit`, `request_reset_duration`,
  `exclude_cached_read_tokens`.

### Who holds a profile

**`gw_profile_assignments`** (user holders). A user can hold a profile from
several sources at once, one row each.

| Column | Notes |
| --- | --- |
| `id`, `user_id`, `profile_id` | |
| `source` | `manual` \| `role` \| `idp` |
| `source_ref` | role ID or mapping-rule ID |
| `expires_at` | |

- Unique `(user_id, profile_id, source)`.
- **Effective source precedence:** `idp` > `role` > `manual`.
- An `idp` row can't be detached by hand.

Group holders use `gw_group_access_profiles` (§2): one shared instance per
group.

**`gw_profile_instances`**:

| Column | Notes |
| --- | --- |
| `id`, `profile_id` | |
| `holder_kind` | `user` \| `team` \| `business_unit` \| `customer` |
| `holder_id` | |
| `profile_version` | |
| `is_active` | |

Unique `(profile_id, holder_kind, holder_id)`.

### Usage counters

- **`gw_budget_usage`**: `instance_id`, `template_id`, `current_usage`,
  `last_reset`, `usage_reset_epoch`, `override_amount`, `override_mode`
  (`cycles` \| `forever`), `override_cycles_remaining`,
  `override_cycles_total`. Primary key `(instance_id, template_id)`.
  - Fields copy upstream's `governance_budgets`, but live in our table
    (add-only).
  - **Propagation** keeps usage when the reset durations match.
- **`gw_rate_limit_usage`**: `instance_id`, `template_id`,
  `token_current_usage`, `token_last_reset`, `request_current_usage`,
  `request_last_reset`.

### Virtual-key ownership

A key has **at most one** owner. Setting one clears the others.

- **Team, BU or customer owner:** upstream's `team_id`, `business_unit_id`
  and `customer_id` columns on `governance_virtual_keys` already exist; we
  use them.
- **User owner:** sidecar **`gw_virtual_key_users`** (`virtual_key_id` as
  primary key, `user_id`). This is upstream's `enterprise_virtual_key_users`
  link under our name. Served to upstream through
  `VirtualKeyAssigneeResolver`.
- **Locked** isn't stored. It's derived as "the owner holds a profile".
- **`gw_virtual_key_rotations`**: `virtual_key_id`, `profile_id`,
  `scheduled_for`, `rotated_at`, `status`. Unique
  `(virtual_key_id, profile_id, scheduled_for)`.

### Charging set for one request (upstream rules)

**A user's own request** (their key or their sign-in):

1. **One** personal instance pays: one that allows the model and has room.
   Deterministic choice **[G]**: the most specific allow (model > provider >
   all), then the most remaining budget, then `profile_id`. If none can pay,
   the group profiles pay alone.
2. Plus **every** team the user is in, **every** BU, and **every** customer
   linked to those teams and BUs, each counted once. That covers profile
   instances and legacy limits alike. A group profile's provider or model
   budget is charged only when it has a line for that provider or model.
3. The request is allowed only if every charged budget and rate limit has
   room. The full cost is added to each.

**A group-owned key:**

| Key owned by | Charged |
| --- | --- |
| team | the key's own limits (if it has no profile), the team, every customer linked to the team |
| BU | the key's own limits (if it has no profile), the BU, every customer linked to the BU |
| customer | the key's own limits (if it has no profile), that customer |

---

## 5. Logs and attribution (log store)

No sidecar is needed. Upstream's `logs` row already carries:

- `user_id`, `user_name`, `user_email`
- `team_id`/`team_ids`, `business_unit_id`/`business_unit_ids`,
  `customer_id`/`customer_ids`, and their names

These are filled from upstream's governance context keys
(`BifrostContextKeyGovernanceTeamIDs` …). DAC filters on those columns
through `QueryScope`. Requests made with a group key stay with the group,
because attribution is stored on the row at write time.

---

## 6. Audit (log store)

### `gw_audit_events`

The columns match the published upstream list (01 §8.2), plus our chain:

- `id`, `type_uri`, `event_type`, `event_time` (µs, UTC), `event_name`,
  `action`, `outcome`, `severity`
- `initiator_id`, `initiator_type`, `initiator_name`, `initiator_host`
- `target_id`, `target_type`, `target_name`
- `observer_id`, `observer_name`
- `reason_code`, `reason_type`, `reason_message`
- `attachments`, `changes` (jsonb), `tags`
- `request_method`, `request_path`, `request_ip`, `user_agent`,
  `request_id`, `session_id` (hash), `auth_method`, `on_behalf_of_id`,
  `duration`
- `signature`, `created_at`
- **[G]** `seq` (bigint, monotonic), `prev_hash`, `row_hash`: the chain, so
  deletions can be detected
- **[G]** `initiator_team_ids`, `initiator_business_unit_ids` (jsonb): for
  DAC. Audit visibility is "own changes + members' changes"

Indexes: `(event_time)`, `(event_name, event_time)`,
`(initiator_id, event_time)`, `(target_type, target_id)`, `(seq)` unique.

### Supporting tables (config store)

- **`gw_audit_signing_keys`**: `key_id`, `key_enc`, `source` (`config` \|
  `generated`), `fingerprint`, `active`, `retired_at`. Holds the generated
  key and the fingerprints of config keys, never config keys in clear.
- **`gw_audit_state`**: a single row with `last_boot_settings` (jsonb,
  secrets as fingerprints), `logging_disabled_recorded`, `chain_head_seq`,
  `chain_head_hash`, `last_retention_checkpoint_seq`.
- **`gw_audit_archive_watermark`**: reserved for P6 object-storage archival.

**Retention:** a purge deletes rows older than N days, then writes an
`audit.retention_purged` checkpoint event. The event records the
first-kept `seq` and its `prev_hash`, so verification restarts cleanly from
there.

---

## 7. Guardrails (config store)

See `05-guardrails-api-spec.md` for the field rules.

- **`gw_guardrail_profiles`**: `id`, `provider_name` (`regex`),
  `policy_name`, `enabled`, `timeout`, `config` (jsonb: patterns, keywords,
  sampling_rate), `created_by`. Unique `(provider_name, policy_name)`.
- **`gw_guardrail_rules`**: every rule field from 05 §2.1 as columns.
  `cel_expression` and `query` (jsonb) are stored. `created_by`.
- **`gw_guardrail_rule_profiles`**: `rule_id`, `profile_id`, `position`.
  Primary key `(rule_id, profile_id)`, unique `(rule_id, position)`.

Upstream's config-file keys (`guardrails_config.guardrail_rules` and
`guardrail_providers`) are synced into these tables using upstream's
`config_hash` pattern.

---

## 8. ER overview

```mermaid
erDiagram
  gw_identity_providers ||--o{ gw_idp_mapping_rules : has
  gw_users ||--o{ gw_user_identities : "signs in as"
  gw_users ||--o| gw_user_attributes : remembers
  gw_users ||--o{ gw_sessions : has
  gw_users ||--o{ gw_api_keys : owns
  gw_roles ||--o{ gw_users : "assigned to"
  gw_roles ||--o{ gw_role_permissions : grants
  gw_permissions ||--o{ gw_role_permissions : ""
  gw_roles ||--o{ gw_role_dac_overrides : scopes
  governance_teams ||--o{ gw_team_members : ""
  gw_business_units ||--o{ gw_business_unit_members : ""
  gw_users ||--o{ gw_team_members : ""
  gw_users ||--o{ gw_business_unit_members : ""
  governance_customers ||--o{ gw_team_customers : ""
  governance_teams ||--o{ gw_team_customers : ""
  governance_customers ||--o{ gw_business_unit_customers : ""
  gw_business_units ||--o{ gw_business_unit_customers : ""
  gw_access_profiles ||--o{ gw_group_access_profiles : "held by team/BU/customer"
  gw_access_profiles ||--o{ gw_budget_templates : ""
  gw_access_profiles ||--o{ gw_rate_limit_templates : ""
  gw_access_profiles ||--o{ gw_profile_provider_configs : ""
  gw_access_profiles ||--o{ gw_profile_resources : ""
  gw_access_profiles ||--o{ gw_access_profile_versions : ""
  gw_roles ||--o{ gw_role_profile_links : ""
  gw_access_profiles ||--o{ gw_role_profile_links : ""
  gw_users ||--o{ gw_profile_assignments : ""
  gw_access_profiles ||--o{ gw_profile_assignments : ""
  gw_access_profiles ||--o{ gw_profile_instances : ""
  gw_profile_instances ||--o{ gw_budget_usage : ""
  gw_profile_instances ||--o{ gw_rate_limit_usage : ""
  governance_virtual_keys ||--o| gw_virtual_key_users : "user owner"
  gw_guardrail_rules ||--o{ gw_guardrail_rule_profiles : ""
  gw_guardrail_profiles ||--o{ gw_guardrail_rule_profiles : ""
```

---

## 9. Open points (for implementation, not for the user)

- **D-1:** exact Postgres types and migration tooling. Upstream uses GORM
  migrations through `framework/migrator`; reuse it.
- **D-2:** which upstream store APIs to use for team and customer writes, so upstream's
  in-memory governance state reloads (`GovernanceManager` reload hooks).
- **D-3:** whether `gw_log_units` is written by our logging hook or by
  extending upstream's log writer through a plugin. Prefer a plugin
  (add-only).
- **D-4:** performance target. The principal cache must
  add <1 ms per request at p99. Upstream advertises ~11 µs overhead, so
  everything on the hot path must come from cache.
