# Data model (H-7)

The logical schema for the gateway's enterprise layer: identity, org tree,
RBAC/DAC, access profiles, audit, and guardrails. It follows decisions 1
(tree), 2 (profiles), 4 (single server, Postgres), 5 (OIDC and Keycloak),
6 (regex guardrails), 9 (keep wire identifiers) and 10 (no SCIM).

This is a design document. Column types are logical; implementing agents
pick exact SQL types and write the migrations.

---

## 0. Principles

1. **Add-only.** Every new table has the prefix `gw_`. Upstream tables
   (`governance_*`, `logs`, …) are **not altered**. Where upstream needs to
   see our data, we either:
   - **mirror** rows into upstream tables through its own store API, e.g. a
     unit of type `team` gets a `governance_teams` row with the same ID; or
   - answer through upstream's resolver hooks (`ExternalQuotaBudgetResolver`,
     `VirtualKeyAssigneeResolver`, `VirtualKeyBusinessUnitResolver`, …).
2. **Two databases, as upstream:**
   - The **config store** (Postgres) holds every `gw_*` table except audit
     events and log sidecars.
   - The **log store** (Postgres) holds `gw_audit_events` and
     `gw_log_units`.
   - v1 supports Postgres only (decision 4). SQLite is out.
3. **IDs** are UUID strings, matching upstream's `varchar(255)` string IDs,
   so mirrored rows can share an ID. Every table has `created_at` and
   `updated_at`. Every user-editable table has `created_by` (user ID,
   nullable), which DAC uses.
4. **Source tracking.** Anything identity can grant (role, membership,
   profile) records **where it came from**. Syncs only change rows from
   their own source.
5. **Caches** (principal, unit sets, compiled CEL, profile instances) are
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
| `kind` | `role` \| `unit` \| `access_profile` |
| `position` | list order: it breaks role ties and drives the `order` strategy |
| `attribute` | dotted claim path, e.g. `realm_access.roles` or `groups` |
| `operator` | `equals` \| `contains` \| `any` (`any` = upstream's `"*"`). Operators come from LiteLLM; `any` matches only when the attribute is present |
| `value` | |
| `target_role_id` | for `role` rules |
| `target_unit_id`, or `target_unit_type` + `target_unit_name` | for `unit` rules. With the type and name pair, a missing unit is auto-created |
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

## 2. Org tree (decision 1)

### `gw_org_unit_types`

| Column | Notes |
| --- | --- |
| `id`, `key` | `key` is a slug, unique |
| `display_name` | |
| `can_own_keys` | |
| `can_hold_profile` | |
| `allows_direct_members` | |
| `allowed_parent_type_ids` | jsonb list; empty = any |
| `mirror_kind` | `team` \| `customer` \| `business_unit` \| null |
| `is_system` | |

Seeded: `customer` (mirror `customer`), `business_unit` (mirror
`business_unit`), `team` (mirror `team`). Admins add more, e.g. `division`,
`department`, `squad`.

### `gw_org_units`

| Column | Notes |
| --- | --- |
| `id` | equals the mirror row's ID when `mirror_kind` is set |
| `type_id`, `name` | unique `(type_id, name)` |
| `parent_id` | nullable: the primary reporting line |
| `access_profile_id` | nullable. At most one profile per unit (upstream: one per group) |
| `disable_content_logging` | tri-state |
| `name_locked` | upstream: BU names immutable; IdP-wildcard-created teams follow IdP renames |
| `source` | `manual` \| `idp` \| `config` |
| `config_hash` | for config.json sync, as upstream |

### `gw_org_unit_links`

Matrix and secondary parents, e.g. one team under several customers
(upstream's many-to-many).

Columns: `child_id`, `parent_id`, `created_by`. Primary key
`(child_id, parent_id)`.

### `gw_org_unit_closure`

Columns: `ancestor_id`, `descendant_id`, `depth`. Primary key
`(ancestor_id, descendant_id)`. Indexed on `(descendant_id)` and
`(ancestor_id, depth)`.

It's built over the **DAG** of `parent_id` plus `gw_org_unit_links`. Each
unit has the self-row `depth 0`. When two paths exist, `depth` is the
shortest.

**Maintenance** happens in the same transaction as the edge change:

- **Insert an edge** (a, d): add `{x ∈ ancestors(a)} × {y ∈ descendants(d)}`
  and keep the minimum depth.
- **Delete or reparent:** recompute the descendants' rows from the remaining
  edges. Org trees are small, so a subtree rebuild is fine.
- **Reject:** cycles (`d` is already an ancestor of `a`), depth > 16, and
  parent types not in `allowed_parent_type_ids`.

### `gw_memberships`

| Column | Notes |
| --- | --- |
| `user_id`, `unit_id` | unique `(user_id, unit_id)`; a single source per row |
| `source` | `manual` \| `claims` (`scim_attr` and `scim_group` are reserved for later) |
| `mapping_rule_id` | nullable |
| `created_by` | |

**Takeover rule:** when an IdP rule grants a membership that exists as
`manual`, the row becomes `claims` and follows the IdP from then on.

### Mirrors into upstream (add-only)

Done through upstream's store API, never with raw SQL:

| Unit type `mirror_kind` | Upstream row | Kept in sync |
| --- | --- | --- |
| `team` | `governance_teams` (same `id`, `name`) | `customer_id` is set to the unit's **nearest** `customer`-kind ancestor. Upstream allows only one, so the full many-to-many lives in our tables |
| `customer` | `governance_customers` (same `id`, `name`) | |
| `business_unit` | none (upstream has no BU table) | upstream's `business_unit_id` columns on `governance_virtual_keys` and `governance_budgets` hold our unit ID |
| any other type | none | ownership and attribution go through our sidecar tables (§4, §5) |

**Upstream-compatible API** (`/api/governance/teams`, `/business-units`,
`/customers`, and their `members`, `users` and `customers` sub-routes) is
served as views over units of those three kinds.

### Deletion semantics (upstream rules, generalized)

| Deleted | Effect |
| --- | --- |
| a unit | its memberships, links, profile attachment and alert rules are removed. Its keys are kept but unowned. Its children are **re-parented** to its parent **[G]**. A customer-kind unit doesn't delete its children, only unlinks them, as upstream |
| a unit type | refused while units of that type exist |

---

## 3. RBAC and DAC

### `gw_permissions`

Seeded from code, read-only. Columns: `id`, `resource`, `operation`,
`description`. Unique `(resource, operation)`.

- **Resources:** the 55 values of the UI `RbacResource` enum, plus
  `OrgUnitTypes` **[G]**.
- **Operations:** `View`, `Create`, `Update`, `Delete`, `Download`,
  `Reveal`, `CreateStandalone`, `ViewAs`.

### `gw_roles`

| Column | Notes |
| --- | --- |
| `id`, `name` (unique), `description` | |
| `is_system` | Admin, Developer and Viewer can't be deleted |
| `dac_scope` | see below |

### Other RBAC tables

- `gw_role_permissions`: `role_id`, `permission_id`. Primary key is the
  pair.
- `gw_role_dac_overrides`: `role_id`, `resource`, `dac_scope`. Primary key
  `(role_id, resource)`.
- `gw_role_profile_links`: `role_id`, `profile_id`, `default_for_new_users`.
  A profile attached to a role.

### DAC scope grammar (decision 1)

Stored as a string, validated on save. Invalid values are rejected; config
entries with invalid values are skipped with a warning.

| Scope | Visible units U(p) for person p | Upstream equivalent |
| --- | --- | --- |
| `own` | none: only p's own rows | `own-data` |
| `member:<type,…\|*>` | units p is directly in, filtered to those types | `team-data` = `member:team`; `business-unit-data` = `member:business_unit` |
| `subtree:<type,…\|*>` | p's direct units of those types, plus all their descendants | (new) "my department and below" = `subtree:department` |
| `ancestor_subtree:<type>` | every ancestor of type T of p's units (closure), plus all *their* descendants | `customer-data` = `ancestor_subtree:customer` |
| `all` | everything | `all-data` |

- Every scope **includes `own`**. Scopes are **not** a ladder, as in
  upstream: `member:team` doesn't include `member:business_unit`.
- Resolution runs at authentication time, giving a `Principal`: `{user_id,
  role_id, perms bitset, scope per resource → set of unit IDs (U) and user
  IDs (members of U)}`. It's cached per user and dropped on membership,
  role, closure or role-scope change.
- Machine credentials:

  | Credential | Scoped as |
  | --- | --- |
  | VK owned by a user | that user's principal |
  | VK owned by unit X | `subtree:*` rooted at X **[G]** (upstream: that group only) |
  | VK with no owner | unscoped |
  | API key | its owner |
  | IdP JWT | that user |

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

Unit holders use `gw_org_units.access_profile_id`: one profile per unit,
giving one shared instance.

**`gw_profile_instances`**: the budget and rate-limit instances.

| Column | Notes |
| --- | --- |
| `id`, `profile_id` | |
| `holder_kind` | `user` \| `unit` |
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

### Virtual-key ownership sidecar

**`gw_virtual_key_owners`**: one owner per key.

| Column | Notes |
| --- | --- |
| `virtual_key_id` | primary key |
| `owner_kind` | `user` \| `unit` |
| `owner_id` | |
| `locked` | true while the owner holds any profile |

- For mirror kinds, the upstream `team_id`, `customer_id` and
  `business_unit_id` columns on `governance_virtual_keys` are also kept in
  sync.
- Other unit types exist only here.
- **`gw_virtual_key_rotations`**: `virtual_key_id`, `profile_id`,
  `scheduled_for`, `rotated_at`, `status`. Unique
  `(virtual_key_id, profile_id, scheduled_for)` guarantees "never rotate
  twice per run".

### Charging set for one request (decision 1 + upstream rule 2)

1. The user's **paying personal instance**: one of their user instances
   whose profile allows the model and still has room. Deterministic choice
   **[G]**: the most specific allow (model > provider > all), then the most
   remaining budget, then `profile_id`.
2. Plus **every unit instance** for U = ancestors(units of the user) from
   the closure, plus link parents, **each counted once**, whose profile has
   a budget line for this provider or model, or a global line.
3. The request is allowed only if **all** charged instances have room. The
   full cost is added to each.
4. A group-owned key is charged on its owner unit's instance plus every
   ancestor unit instance.

Upstream charged only customers above teams and BUs. The tree generalizes
this to every ancestor level that holds a profile.

---

## 5. Logs and attribution (log store)

Upstream's `logs` row already carries:

- `virtual_key_id`, `user_id`, `user_name`, `user_email`
- `team_id(s)`, `customer_id(s)`, `business_unit_id(s)` and their names
- `project_id`

These are filled from governance context keys. The gateway fills them for
the three mirror kinds.

**`gw_log_units`** (sidecar, log store): `log_id`, `unit_id`. Indexed on
`(unit_id, log_id)`.

- It holds **every** unit (all types, the whole ancestor set) the request
  was attributed to, written at log time. DAC and analytics filter through
  it.
- It's stored, not computed, so requests made with a group key stay with
  the group after the sender leaves.
- MCP logs get the same sidecar: `gw_mcp_log_units`.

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
- **[G]** `initiator_unit_ids` (jsonb): for DAC. Audit visibility is "own
  changes + members' changes"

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
  gw_org_unit_types ||--o{ gw_org_units : types
  gw_org_units ||--o{ gw_org_units : "parent_id"
  gw_org_units ||--o{ gw_org_unit_links : "matrix parent"
  gw_org_units ||--o{ gw_org_unit_closure : "ancestor/descendant"
  gw_users ||--o{ gw_memberships : ""
  gw_org_units ||--o{ gw_memberships : ""
  gw_access_profiles ||--o{ gw_budget_templates : ""
  gw_access_profiles ||--o{ gw_rate_limit_templates : ""
  gw_access_profiles ||--o{ gw_profile_provider_configs : ""
  gw_access_profiles ||--o{ gw_profile_resources : ""
  gw_access_profiles ||--o{ gw_access_profile_versions : ""
  gw_access_profiles ||--o{ gw_role_profile_links : ""
  gw_roles ||--o{ gw_role_profile_links : ""
  gw_access_profiles ||--o{ gw_profile_assignments : ""
  gw_users ||--o{ gw_profile_assignments : ""
  gw_org_units }o--o| gw_access_profiles : "holds one"
  gw_access_profiles ||--o{ gw_profile_instances : ""
  gw_profile_instances ||--o{ gw_budget_usage : ""
  gw_profile_instances ||--o{ gw_rate_limit_usage : ""
  gw_virtual_key_owners }o--|| gw_users : "owner (user)"
  gw_virtual_key_owners }o--|| gw_org_units : "owner (unit)"
  gw_guardrail_rules ||--o{ gw_guardrail_rule_profiles : ""
  gw_guardrail_profiles ||--o{ gw_guardrail_rule_profiles : ""
```

---

## 9. Open points (for implementation, not for the user)

- **D-1:** exact Postgres types and migration tooling. Upstream uses GORM
  migrations through `framework/migrator`; reuse it.
- **D-2:** which upstream store APIs to use for mirror writes, so upstream's
  in-memory governance state reloads (`GovernanceManager` reload hooks).
- **D-3:** whether `gw_log_units` is written by our logging hook or by
  extending upstream's log writer through a plugin. Prefer a plugin
  (add-only).
- **D-4:** performance target. The closure lookup plus principal cache must
  add <1 ms per request at p99. Upstream advertises ~11 µs overhead, so
  everything on the hot path must come from cache.
