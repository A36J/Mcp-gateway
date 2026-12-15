#!/usr/bin/env bash
# Starts the upstream binary and the gateway binary side by side, each with an
# empty app dir, and checks that they answer the same routes the same way.
#
#   gateway/scripts/smoke.sh <upstream-binary> <gateway-binary>
#
# It compares status codes and content types. For JSON bodies it also compares
# the set of top-level keys, since values such as versions and timestamps
# legitimately differ. Used by CI (plan step P0) and kept as a regression
# check for later phases. Exits 1 on any difference.
set -euo pipefail

upstream_bin="$1"
gateway_bin="$2"
work="$(mktemp -d)"
pids=()
cleanup() {
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="$repo_root/framework/modelcatalog/datasheet/testdata"

start() { # name binary port
	mkdir -p "$work/$1"
	# Pricing and model-parameter data come from upstream's bundled test
	# fixtures, so neither binary needs to reach the internet at boot.
	cat >"$work/$1/config.json" <<EOF
{
  "framework": {
    "pricing": {
      "pricing_url": "file://$fixtures/pricing.json",
      "model_parameters_url": "file://$fixtures/model-parameters.json",
      "mcp_library_sync_interval": 0
    }
  }
}
EOF
	"$2" -port "$3" -host 127.0.0.1 -app-dir "$work/$1" -log-style pretty >"$work/$1.log" 2>&1 &
	pids+=("$!")
}

wait_ready() { # name port
	for _ in $(seq 1 120); do
		if curl -fsS -o /dev/null 2>/dev/null "http://127.0.0.1:$2/health"; then return 0; fi
		sleep 0.5
	done
	echo "$1 did not become healthy; log:" >&2
	tail -50 "$work/$1.log" >&2
	return 1
}

start upstream "$upstream_bin" 18080
start gateway "$gateway_bin" 18081
wait_ready upstream 18080
wait_ready gateway 18081

shape() { # port path -> "status content-type keys"
	local headers body status ctype keys
	headers="$work/headers"
	body="$(curl -sS -D "$headers" "http://127.0.0.1:$1$2" || true)"
	status="$(awk 'NR==1{print $2}' "$headers")"
	ctype="$(grep -i '^content-type:' "$headers" | head -1 | cut -d' ' -f2- | tr -d '\r' | cut -d';' -f1)"
	keys="-"
	if [ "$ctype" = "application/json" ]; then
		keys="$(printf '%s' "$body" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print(",".join(sorted(d)) if isinstance(d,dict) else type(d).__name__)
except Exception: print("unparseable")')"
	fi
	echo "$status $ctype $keys"
}

fail=0
for route in /health /api/version /api/session/is-auth-enabled /api/config /v1/models / /workspace/logs; do
	a="$(shape 18080 "$route")"
	b="$(shape 18081 "$route")"
	if [ "$a" = "$b" ]; then
		printf 'same  %-32s %s\n' "$route" "$a"
	else
		printf 'DIFF  %-32s upstream=[%s] gateway=[%s]\n' "$route" "$a" "$b"
		fail=1
	fi
done
exit "$fail"
