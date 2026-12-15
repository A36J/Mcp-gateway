#!/usr/bin/env bash
# Builds the gateway binary with its embedded dashboard.
#
#   gateway/scripts/build.sh [output-path]      default output: tmp/gateway
#
# Environment:
#   GATEWAY_ENTERPRISE_UI=1  Build the dashboard with the gateway's own
#                            enterprise UI (gateway/ui, linked in as
#                            ui/app/enterprise). Off by default until the
#                            backend runs in enterprise mode (plan step P1):
#                            linking it switches the dashboard into enterprise
#                            mode.
#   SKIP_UI=1                Reuse the dashboard already in gateway/cmd/gateway/ui.
#   GO_TOOLCHAIN             Go toolchain to use (default go1.27.4, as upstream's go.mod needs).
#
# Upstream files are never modified. The ui/app/enterprise link is gitignored
# by upstream and is removed again when the build finishes.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$repo_root/tmp/gateway}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
embed_dir="$repo_root/gateway/cmd/gateway/ui"
link="$repo_root/ui/app/enterprise"
export GOTOOLCHAIN="${GO_TOOLCHAIN:-go1.27.4}"

remove_link() {
	if [ -L "$link" ]; then rm "$link"; fi
}

if [ "${SKIP_UI:-0}" != "1" ]; then
	node "$repo_root/gateway/scripts/ui-stubs.mjs" --check

	if [ -e "$link" ] && [ ! -L "$link" ]; then
		echo "error: $link exists and is not the gateway's link; refusing to touch it" >&2
		exit 1
	fi
	remove_link
	if [ "${GATEWAY_ENTERPRISE_UI:-0}" = "1" ]; then
		ln -s ../../gateway/ui "$link"
		trap remove_link EXIT
		echo "dashboard: gateway enterprise UI"
	else
		echo "dashboard: upstream UI (GATEWAY_ENTERPRISE_UI not set)"
	fi

	(
		cd "$repo_root/ui"
		if [ ! -d node_modules ]; then npm ci; fi
		npx vite build
		npm run typecheck
	)

	rm -rf "$embed_dir"
	cp -r "$repo_root/ui/out" "$embed_dir"
	echo "Placeholder. gateway/scripts/build.sh replaces this directory with the built dashboard." >"$embed_dir/.placeholder"
fi

mkdir -p "$(dirname "$out")"
(
	cd "$repo_root/gateway"
	CGO_ENABLED=1 GOWORK=off go build -trimpath \
		-ldflags "-X main.Version=${GATEWAY_VERSION:-v0.0.0-dev}" \
		-o "$out" ./cmd/gateway
)
echo "built $out"
