# Can upstream's hierarchy, roles and profiles be extended? (decision 1)

Sources:

- upstream `maximhq/bifrost` at `fa9d850973929a63e50ee4515b23d0b9df1229b9`
  - `docs/enterprise/teams-business-units-customers.mdx`
  - `data-access-control.mdx`
  - `rbac.mdx`
  - `access-profiles.mdx`
  - `docs/features/governance/virtual-keys.mdx`
  - `docs/openapi/openapi.json`
- the UI stub `ui/app/_fallbacks/enterprise/lib/contexts/rbacContext.tsx`

## Org hierarchy: fixed kinds, unlimited instances

**Evidence:**

- **Docs:** "three kinds of group, on top of individual users": Customers,
  Business units, Teams. The customer is "the top level" and the "highest
  hierarchy level".
- **Membership table** (teams-business-units-customers.mdx):
  - A customer belongs to nothing.
  - A BU or team belongs to "any number of customers".
  - Users belong to teams and BUs.
  - Users reach customers only through their teams and BUs.
- **OpenAPI schemas:**
  - `Team`: `id, name, customer_id, customer, budgets, virtual_keys, profile,
    config, claims, …`. There is **no `parent_id`**.
  - `Customer`: `id, name, budget(s), teams, virtual_keys, …`.
  - Business-unit routes have no parent or type fields either.
  - The only link routes are `/teams/{id}/customers`,
    `/business-units/{id}/customers`, `/customers/{id}/teams` and
    `/customers/{id}/business-units`.
- **DAC scopes** are a closed enum: `own-data | team-data |
  business-unit-data | customer-data | all-data`. A new level would need a
  new enum value, so the code itself would have to change.
- I searched the docs for nested, sub-team, parent or custom level types
  and found nothing.

**Conclusion:** you can create any number of customers, BUs and teams, and
link teams and BUs to several customers. You **cannot** add a level, nest
teams, or nest BUs. A real chart (company → division → department → team →
squad) has to be flattened: the deeper levels become teams or BUs, and only
the customer level rolls up.

## Roles: unlimited custom roles, fixed permission catalogue

- There are system roles (Admin, Developer, Viewer). Their permissions can
  be edited, but the roles can't be deleted. Custom roles can be added
  freely.
- What a role can grant is (resource, operation) pairs from a fixed
  catalogue: about 55 resources in the UI enum and 9 operations. You can't
  define a new resource.
- One role per user. DAC scope is set per role, with per-resource overrides.

## Access profiles: fully reusable and composable

- There's no limit on the number of profiles.
- A profile can be applied to users (manually, through a role, or through an
  IdP mapping). Each user gets their own copy with their own counters.
- It can also be attached to a team, BU or customer, as one shared pool.
- A user can hold several. Access adds up: the user can reach anything any
  of their profiles allows. On each request, one personal profile pays and
  every group profile above the user is charged.

## What this means for the gateway

> **Outcome:** the user chose upstream's fixed model exactly (see
> `../decisions.md` item 1). The tree analysis below is kept for the record
> only.

The user's instinct ("extensible") holds for **roles and profiles** but not
for **levels**. To model *any* organization's internal hierarchy, the
gateway needs:

- **typed units** (admin-defined kinds such as division, department, team),
  and
- **parent links** with subtree queries (a closure table).

The DAC scopes then become tree-aware: `own | unit | unit_subtree |
unit_type:<kind> | all`. Upstream's three kinds become seeded unit types,
which keeps its API and UI extension points compatible. Full design:
`01-upstream-enterprise-spec.md` §4.3.
