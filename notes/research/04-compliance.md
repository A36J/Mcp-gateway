# Compliance and clean-room rules

This is not legal advice. It summarizes what was checked on 2026-12-15 and
the rules agents follow. Before any commercial release, have a lawyer review
it once.

## Sources and their licences

| Source | Licence | Checked |
| --- | --- | --- |
| Upstream gateway repo `maximhq/bifrost@fa9d850`: code, `docs/` (including `docs/enterprise/**`), `docs/openapi/**`, UI stubs | Apache-2.0, one root `LICENSE`, "Copyright 2025 H3 Labs Inc.", no `NOTICE` file | Searched the enterprise docs for "proprietary", "confidential" and "all rights reserved": no restrictive notices. The only hits were the OAuth term "confidential client" |
| LiteLLM `BerriAI/litellm@b8de3d1`, everything outside `litellm/enterprise/` | MIT, "Copyright (c) 2023 Berri AI" | Root `LICENSE` |
| LiteLLM `litellm/enterprise/**` | BerriAI Enterprise License (needs a paid subscription) | **Off limits. Don't read it.** |
| Gitleaks rules (if ever used) | MIT | Not in scope now (decision 6) |

## Conclusions

- Forking and extending the Apache-2.0 upstream, closed additions included,
  is allowed.
- Rebuilding features from **public docs** is ordinary clean-room work.
  Copyright protects expression, not functionality.
- Matching the published **API shapes** for compatibility carries low risk
  (Google v. Oracle in the US; SAS v. WPL in the EU). It's the greyest item,
  so it's flagged for legal sign-off.

## Obligations

1. Keep upstream's `LICENSE` and copyright notice. Add a `NOTICE` for the
   fork, plus the MIT notices for any LiteLLM data or code we copy (e.g.
   `patterns.json`).
2. Mark upstream files we change. This should be rare, since the plan is
   add-only.
3. **No upstream trademark** (Apache-2.0 §6): the name never appears in the
   product (decision 7). Don't use their logos.
4. Never copy doc prose into code, docs or UI strings. Write our own.

## Risks to rule out (the user needs to confirm these)

1. **Contracts.** Has anyone on the project signed up for upstream's or
   LiteLLM's enterprise trial, signed an NDA, or accepted terms that forbid
   reverse engineering or building competing products? Also check the
   employer's policy.
2. **Clean-room discipline.** Nobody who has seen closed enterprise
   binaries, images or private code implements the matching feature.
3. **Patents.** Apache-2.0's patent grant covers only contributed OSS code.
   Before commercial release, search for patents held by H3 Labs / Maxim
   (and BerriAI) on things like profile billing or DAC.

Separately, product compliance (SOC 2, GDPR) is about how the gateway is
built and run, not about these sources. The audit log design helps there.
