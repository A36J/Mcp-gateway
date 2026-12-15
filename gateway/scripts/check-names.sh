#!/usr/bin/env bash
# Fails if gateway-written user-facing text uses the upstream product name.
# Upstream module paths, wire identifiers (x-bf-*, bifrost_config) and
# references in comments that cite upstream sources are allowed; stub files
# (which only re-export upstream modules) are skipped.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

status=0
while IFS= read -r -d '' file; do
	if grep -q 'gateway-ui-stub' "$file"; then continue; fi
	# Files that replace the upstream name must contain it; they say so.
	if grep -q 'gateway-check-names: replaces-upstream-name' "$file"; then continue; fi
	# -H keeps the filename even for a single file.
	# Only text a person can read counts: string literals and JSX text, i.e. the
	# name right after a quote, backtick or '>' with no closing delimiter
	# between. Identifiers (upstream Go/TS symbols) are not user-facing.
	hits="$(grep -HnE "[\"'\`>][^\"'\`<]*[Bb][Ii][Ff][Rr][Oo][Ss][Tt]" "$file" \
		| grep -vE '^[^:]+:[0-9]+:\s*(import\b|export\b.*\bfrom\b|//|\*|"github\.com/)' \
		| grep -viE 'github\.com/maximhq/bifrost|x-bf-|x-bifrost-|bifrost_config|is_bifrost_error|BIFROST_[A-Z_]+' || true)"
	if [ -n "$hits" ]; then
		echo "$hits"
		status=1
	fi
done < <(find gateway/ui gateway/cmd gateway/internal -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.go' \) ! -name '*_test.go' -print0 2>/dev/null)
if [ "$status" -ne 0 ]; then
	echo "Use 'the gateway' (or an i18n key) instead of the upstream product name in user-facing text." >&2
fi
exit "$status"
