# Catalog feed format

The central team publishes the catalog as static files under one HTTPS base
URL. Every gateway polls it. This document specifies the files and what a
gateway does with them. It does not specify the publishing tool, which is out
of scope. `src/mcpgw_mocks/feedgen.py` writes this layout for tests and the
dev stack.

## Layout

```
<base>/index.json                     the index, signed
<base>/index.json.sig                 detached Ed25519 signature over index.json
<base>/versions/<v>/catalog.json      one immutable file per catalog version
```

Example base URL: `https://catalog.example.com/mcp/v1`. The gateway setting is
`MCPGW_FEED_URL`.

## `index.json`

```json
{
  "schema": 1,
  "sequence": 42,
  "generated_at": "2026-12-10T09:00:00Z",
  "latest": "2026.12.2",
  "versions": [
    {"version": "2026.12.1", "sha256": "9f2c...e1", "path": "versions/2026.12.1/catalog.json"},
    {"version": "2026.12.2", "sha256": "41aa...07", "path": "versions/2026.12.2/catalog.json"}
  ]
}
```

| Field | Rules |
|---|---|
| `schema` | `1`. Any other value is an error: the index is not used. |
| `sequence` | Integer that increases with every publish. A gateway refuses an index whose `sequence` is lower than the one it has loaded (rollback protection; see below). |
| `generated_at` | RFC 3339 time. Informational. |
| `expires_at` | Optional RFC 3339 time with a zone. Once it has passed, gateways refuse the index ("index.json expired"), so a host that keeps serving an old index is caught. Publishers should set it and re-sign before it passes. |
| `latest` | The version gateways load. It must appear exactly once in `versions`. Matches `^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`. |
| `versions[]` | Every published version: `version`, `sha256` (lower-case hex SHA-256 of the exact bytes of that version's `catalog.json`), `path` (informational; gateways always build `versions/<version>/catalog.json`). |

Old versions stay listed and stay published, so a version is never rewritten.
A curator can roll back on purpose by publishing a new version (higher
`sequence`) whose content equals an old one.

## `index.json.sig`

A detached signature, so `index.json` stays plain JSON that any tool can read:

```json
{"alg": "Ed25519", "keyid": "+6Qo0Ex9FcX7ScQv", "sig": "<base64 of the 64-byte Ed25519 signature>"}
```

- The signature covers the **exact bytes** of `index.json` as served. Nothing
  is canonicalised.
- `alg` must be `Ed25519`.
- `keyid` is informational. It is the first 16 characters of the base64 public
  key, to help operators. The gateway tries every configured key.
- Public keys are raw 32-byte Ed25519 keys, base64-encoded (standard or
  URL-safe alphabet). They are set in `MCPGW_FEED_PUBLIC_KEYS`, comma-separated.
  To rotate a key, publish signatures under the new key only after every
  gateway lists both keys, then remove the old key from the gateways.

Why a detached signature and not an envelope: the index stays readable by
anything that reads JSON, and verifying it needs no parser before the
signature check (the bytes are verified first, then parsed).

## `versions/<v>/catalog.json`

```json
{
  "schema": 1,
  "version": "2026.12.2",
  "entries": [ { "...": "a server.json with _meta[\"ai.greenlight/recipe\"]" } ]
}
```

- `schema` is `1`; `version` must equal the index's `latest`.
- `entries` holds the complete catalog: every entry, not a delta. Each entry
  is a standard MCP Registry `server.json` (schema `2025-12-11`) with the
  `ai.greenlight/recipe` extension (see DESIGN.md §Schema changes for the
  rules).
- A version's file never changes after it is published. Its hash is in the
  signed index.

## Gateway behaviour

Each poll, in this order:

1. **Conditional GET** of `index.json` with `If-None-Match` / `If-Modified-Since`
   from the last good load. `304 Not Modified` ends the poll as a success.
2. GET `index.json.sig` and **verify** the signature over the index bytes with
   the configured keys.
3. Parse the index. **Refuse a lower `sequence`** than the loaded one, and
   one below `MCPGW_FEED_MIN_SEQUENCE` (which protects a fresh database, where
   nothing is loaded yet to compare with, from a replayed old index). **Refuse
   an expired index** (`expires_at` in the past). If `latest` and its `sha256`
   equal what is loaded, only the ETag is stored.
4. GET `versions/<latest>/catalog.json` and check its **SHA-256** against the
   index.
5. Parse the catalog. Validate **each entry on its own**: an invalid entry is
   skipped and listed with its error, and the rest still load. An entry with
   an unknown `_meta["ai.greenlight/recipe"].schema` number is skipped with a
   reported error. It never fails the whole catalog.
6. Store the version in one transaction (see "Removed entries").

All feed requests go through the gateway's network policy, follow **no
redirects**, and are size-capped: index 1 MiB, signature 64 KiB, catalog
32 MiB.

**Any failure in steps 1 to 5** (unreachable feed, HTTP error, bad signature,
unknown key, rollback, hash mismatch, malformed index or catalog) leaves the
**last good catalog** in place. The error is recorded in the catalog status
and the failure count goes up. The next successful poll clears both.

**Schedule.** Every replica runs a poll loop every `MCPGW_FEED_POLL_SECONDS`
(default 900 s, with ±10% jitter). A Postgres advisory lock lets only one
replica poll at a time, and a replica skips its turn when another replica
checked within 90% of the interval. The console's **Refresh** forces a poll:
it waits for the lock, skips the conditional headers and returns the new
status.

**Catalog status** (`GET /api/admin/catalog/status`): `version`, `sequence`,
`loaded_at`, `last_check_at`, `last_success_at`, `last_error`,
`failure_count`, `skipped[]` (`{index, id, name, error}` for each skipped entry
of the loaded version) and `entry_count`.

### Removed entries

- An entry that is absent from the newly loaded version is marked removed
  (`removed_at`). Servers created from it keep working, and they show as
  **detached** until the entry returns. This follows Obot's behaviour.
- An entry that is still present but **invalid** (skipped) is *not* treated
  as removed. Its last good copy stays, and its servers stay attached. A
  partial set cannot tell "removed" from "broken", so the gateway does not
  guess. This rule is also Obot's.
- If a removed entry reappears, its servers attach again and normal
  update-available rules apply.

### Threats covered, and not covered

| Threat | Covered by |
|---|---|
| Tampered index or catalog in transit or at the host | signature over the index; SHA-256 of the catalog in the signed index |
| Replay of an older, validly signed index (freeze or rollback) | `sequence` must not go down; `MCPGW_FEED_MIN_SEQUENCE` covers a fresh database; `expires_at` |
| A poisoned entry breaking the gateway | per-entry validation; `extra="forbid"` on the recipe; skipped entries are listed |
| Indefinite freeze (the host keeps serving the same old index) | Covered when the publisher sets `expires_at`. Without it, status shows `last_success_at` and the loaded version, so a monitor can alert. |
| Compromised signing key | Out of band: rotate keys in `MCPGW_FEED_PUBLIC_KEYS`. |

## Example: building a test feed

```bash
python -m mcpgw_mocks.feedgen /tmp/feed 2026.12.1 fixtures/catalog/*.json --key /tmp/feed.key
# prints the public key to put in MCPGW_FEED_PUBLIC_KEYS
python -m http.server 8000 -d /tmp/feed
```

The test suite builds a valid feed and tampered ones (bad signature, wrong
key, hash mismatch, rollback, missing index) in `tests/test_catalog.py`.
