#!/usr/bin/env bash
# Builds the gateway binary with its embedded dashboard.
#
#   gateway/scripts/build.sh [output-path]      default output: tmp/gateway
#
# Environment:
#   GATEWAY_ENTERPRISE_UI=0  Build the plain upstream dashboard instead of the
#                            gateway's own (gateway/ui, linked in as
#                            ui/app/enterprise). Default 1 since P1: the
#                            gateway's sign-in, sessions and branding need it.
#   SKIP_UI=1                Reuse the dashboard already in gateway/cmd/gateway/ui.
#   GO_TOOLCHAIN             Go toolchain to use (default go1.27.4, as upstream's go.mod needs).
#   GATEWAY_VERSION          Version stamped into the binary (default v1.0.0, upstream's default).
#   BUILD_TAGS               Extra Go build tags, as upstream's `make build`.
#   GATEWAY_STATIC=1         Link statically on Linux, as upstream's release build does
#                            (needs static libc, e.g. in an Alpine image).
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

# Only ever remove a link this script made, never a developer's own link
# to some other enterprise UI checkout.
our_link() { [ -L "$link" ] && [ "$(readlink "$link")" = "../../gateway/ui" ]; }
remove_link() {
	if our_link; then rm "$link"; fi
}

if [ "${SKIP_UI:-0}" != "1" ]; then
	node "$repo_root/gateway/scripts/ui-stubs.mjs" --check

	if { [ -e "$link" ] || [ -L "$link" ]; } && ! our_link; then
		echo "error: $link exists and is not the gateway's link; move it away first" >&2
		exit 1
	fi
	remove_link
	if [ "${GATEWAY_ENTERPRISE_UI:-1}" = "1" ]; then
		ln -s ../../gateway/ui "$link"
		trap remove_link EXIT
		echo "dashboard: gateway enterprise UI"
	else
		echo "dashboard: plain upstream UI (GATEWAY_ENTERPRISE_UI=0)"
	fi

	(
		cd "$repo_root/ui"
		if [ ! -d node_modules ]; then npm ci; fi
		npx vite build
		npm run typecheck
	)

	rm -rf "$embed_dir"
	cp -r "$repo_root/ui/out" "$embed_dir"
	# The code editor's engine, served by the gateway instead of a CDN
	# (gateway/ui/lib/codeEditorAssets.ts).
	mkdir -p "$embed_dir/monaco"
	cp -r "$repo_root/ui/node_modules/monaco-editor/min/vs" "$embed_dir/monaco/vs"
	echo "Placeholder. gateway/scripts/build.sh replaces this directory with the built dashboard." >"$embed_dir/.placeholder"
fi

mkdir -p "$(dirname "$out")"
(
	cd "$repo_root/gateway"
	ldflags="-w -s -X main.Version=${GATEWAY_VERSION:-v1.0.0}"
	if [ "${GATEWAY_STATIC:-0}" = "1" ] && [ "$(uname -s)" = "Linux" ]; then
		ldflags="-w -s -extldflags -static -X main.Version=${GATEWAY_VERSION:-v1.0.0}"
	fi
	# Same flags as upstream's `make build`: sqlite_static, stripped, trimpath.
	CGO_ENABLED=1 GOWORK=off go build -trimpath \
		-tags "sqlite_static ${BUILD_TAGS:-}" \
		-ldflags "$ldflags" \
		-o "$out" ./cmd/gateway
)
echo "built $out"
