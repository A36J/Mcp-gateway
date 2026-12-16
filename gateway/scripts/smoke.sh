#!/usr/bin/env bash
# Starts the upstream binary and the gateway binary side by side and checks
# that they answer the same routes the same way.
#
#   gateway/scripts/smoke.sh <upstream-binary> <gateway-binary>
#
# Environment:
#   SMOKE_POSTGRES_DSN  Also run the comparison with Postgres config and log
#                       stores, e.g. "host=127.0.0.1 port=5432 user=postgres
#                       password=postgres sslmode=disable". Each binary gets its
#                       own throwaway databases, created and dropped with psql.
#
# It compares status codes and content types, and for JSON bodies the set of
# top-level keys (values such as versions and timestamps legitimately
# differ), on the routes the gateway must serve exactly as upstream does.
# Then it checks the gateway's own behaviour: management routes need a
# gateway credential, and the break-glass admin can sign in and use them.
# Exits 1 on any difference or failed check, or if either server stops.
set -euo pipefail

upstream_bin="$1"
gateway_bin="$2"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="$repo_root/framework/modelcatalog/datasheet/testdata"
work="$(mktemp -d)"
pids=()
dbs=()

cleanup() {
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	for db in "${dbs[@]}"; do psql "$SMOKE_POSTGRES_DSN dbname=postgres" -qc "DROP DATABASE IF EXISTS $db" >/dev/null 2>&1 || true; done
	rm -rf "$work"
}
trap cleanup EXIT

free_port() {
	python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

# write_config <dir> <mode> <name>: mode is "default" or "postgres".
write_config() {
	local stores=""
	if [ "$2" = "postgres" ]; then
		local cdb="smoke_${3}_config_$$" ldb="smoke_${3}_logs_$$"
		for db in "$cdb" "$ldb"; do
			psql "$SMOKE_POSTGRES_DSN dbname=postgres" -qc "CREATE DATABASE $db" >/dev/null
			dbs+=("$db")
		done
		local host port user password
		host="$(sed -n 's/.*host=\([^ ]*\).*/\1/p' <<<"$SMOKE_POSTGRES_DSN")"
		port="$(sed -n 's/.*port=\([^ ]*\).*/\1/p' <<<"$SMOKE_POSTGRES_DSN")"
		user="$(sed -n 's/.*user=\([^ ]*\).*/\1/p' <<<"$SMOKE_POSTGRES_DSN")"
		password="$(sed -n 's/.*password=\([^ ]*\).*/\1/p' <<<"$SMOKE_POSTGRES_DSN")"
		stores=$(cat <<EOF
  "config_store": {"enabled": true, "type": "postgres", "config": {"host": "$host", "port": "${port:-5432}", "user": "$user", "password": "$password", "db_name": "$cdb", "ssl_mode": "disable"}},
  "logs_store": {"enabled": true, "type": "postgres", "config": {"host": "$host", "port": "${port:-5432}", "user": "$user", "password": "$password", "db_name": "$ldb", "ssl_mode": "disable"}},
EOF
)
	fi
	# Pricing and model-parameter data come from upstream's bundled test
	# fixtures, so neither binary needs the internet at boot.
	cat >"$1/config.json" <<EOF
{
$stores
  "framework": {
    "pricing": {
      "pricing_url": "file://$fixtures/pricing.json",
      "model_parameters_url": "file://$fixtures/model-parameters.json",
      "mcp_library_sync_interval": 0
    }
  }
}
EOF
}

start() { # name binary port mode
	mkdir -p "$work/$1"
	write_config "$work/$1" "$4" "$1"
	GATEWAY_ADMIN_EMAIL=smoke@local GATEWAY_ADMIN_PASSWORD=smoke-password-123 \
		"$2" -port "$3" -host 127.0.0.1 -app-dir "$work/$1" -log-style pretty >"$work/$1.log" 2>&1 &
	pids+=("$!")
	eval "pid_$1=$!"
}

alive() { # name
	local var="pid_$1"
	kill -0 "${!var}" 2>/dev/null
}

wait_ready() { # name port
	for _ in $(seq 1 120); do
		if ! alive "$1"; then
			echo "$1 exited during startup; log:" >&2
			tail -50 "$work/$1.log" >&2
			return 1
		fi
		if curl -fsS -o /dev/null "http://127.0.0.1:$2/health" 2>/dev/null; then return 0; fi
		sleep 0.5
	done
	echo "$1 did not become healthy; log:" >&2
	tail -50 "$work/$1.log" >&2
	return 1
}

shape() { # port path -> "status content-type keys"
	local headers="$work/headers" body status ctype keys
	rm -f "$headers"
	if ! body="$(curl -sS -D "$headers" -w '\n%{http_code}' "http://127.0.0.1:$1$2" 2>/dev/null)"; then
		echo "curl-failed"
		return
	fi
	status="${body##*$'\n'}"
	body="${body%$'\n'*}"
	ctype="$(grep -i '^content-type:' "$headers" | head -1 | cut -d' ' -f2- | tr -d '\r' | cut -d';' -f1)"
	keys="-"
	if [ "$ctype" = "application/json" ]; then
		keys="$(printf '%s' "$body" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print(",".join(sorted(d)) if isinstance(d,dict) else type(d).__name__)
except Exception: print("unparseable")')"
	fi
	echo "$status ${ctype:--} $keys"
}

compare() { # mode
	local up gw fail=0
	up="$(free_port)"
	gw="$(free_port)"
	start upstream "$upstream_bin" "$up" "$1"
	start gateway "$gateway_bin" "$gw" "$1"
	wait_ready upstream "$up"
	wait_ready gateway "$gw"
	echo "== $1 stores"
	for route in /health /api/version /api/session/is-auth-enabled / /workspace/logs; do
		local a b
		a="$(shape "$up" "$route")"
		b="$(shape "$gw" "$route")"
		if [ "$a" = "$b" ] && [ "$a" != "curl-failed" ]; then
			printf 'same  %-32s %s\n' "$route" "$a"
		else
			printf 'DIFF  %-32s upstream=[%s] gateway=[%s]\n' "$route" "$a" "$b"
			fail=1
		fi
	done
	# The gateway's own behaviour.
	expect() { # description expected-status actual-status
		if [ "$2" = "$3" ]; then printf 'ok    %-44s %s\n' "$1" "$3"; else printf 'FAIL  %-44s want %s got %s\n' "$1" "$2" "$3"; fail=1; fi
	}
	local base="http://127.0.0.1:$gw" jar="$work/jar"
	expect "management route without credential" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/config")"
	expect "upstream setup token is not accepted" 401 "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Bifrost-Setup-Token: x' "$base/api/config")"
	expect "break-glass admin login" 200 "$(curl -s -o /dev/null -w '%{http_code}' -c "$jar" -H "Origin: $base" -H 'Content-Type: application/json' \
		-d '{"username":"smoke@local","password":"smoke-password-123"}' "$base/api/session/login")"
	expect "signed-in /api/config" 200 "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" "$base/api/config")"
	expect "signed-in governance routes exist" 200 "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" "$base/api/governance/virtual-keys")"
	expect "cookie write without Origin refused" 403 "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" -X POST -H 'Content-Type: application/json' -d '{}' "$base/api/governance/teams")"
	# Org hierarchy on upstream's real tables: a team linked to a customer
	# through the gateway shows up under the customer, and deleting the team
	# through upstream's route removes the gateway's link.
	local w=(-s -b "$jar" -H "Origin: $base" -H 'Content-Type: application/json')
	local cid tid buid
	cid="$(curl "${w[@]}" -d '{"name":"smoke-customer"}' "$base/api/governance/customers" | jq -r '.customer.id // .id')"
	tid="$(curl "${w[@]}" -d '{"name":"smoke-team"}' "$base/api/governance/teams" | jq -r '.team.id // .id')"
	buid="$(curl "${w[@]}" -d '{"name":"smoke-unit"}' "$base/api/governance/business-units" | jq -r '.id')"
	expect "link team to customer" 200 "$(curl "${w[@]}" -o /dev/null -w '%{http_code}' -d "{\"customer_id\":\"$cid\"}" "$base/api/governance/teams/$tid/customers")"
	expect "link business unit to customer" 200 "$(curl "${w[@]}" -o /dev/null -w '%{http_code}' -d "{\"customer_id\":\"$cid\"}" "$base/api/governance/business-units/$buid/customers")"
	expect "customer lists the team" 1 "$(curl "${w[@]}" "$base/api/governance/customers/$cid/teams" | jq '.teams | length')"
	expect "upstream team carries the first customer" "$cid" "$(curl "${w[@]}" "$base/api/governance/teams/$tid" | jq -r '.team.customer_id')"
	expect "delete team through upstream" 200 "$(curl "${w[@]}" -o /dev/null -w '%{http_code}' -X DELETE "$base/api/governance/teams/$tid")"
	expect "team link removed with the team" 0 "$(curl "${w[@]}" "$base/api/governance/customers/$cid/teams" | jq '.teams | length')"
	expect "customer still lists the business unit" 1 "$(curl "${w[@]}" "$base/api/governance/customers/$cid/business-units" | jq '.business_units | length')"
	expect "inference without credential (enforced by default)" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$base/v1/models")"
	expect "logout" 200 "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" -H "Origin: $base" -X POST "$base/api/session/logout")"
	expect "session gone after logout" 401 "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" "$base/api/config")"

	for name in upstream gateway; do
		if ! alive "$name"; then
			echo "$name stopped during the comparison; log:" >&2
			tail -50 "$work/$name.log" >&2
			fail=1
		fi
	done
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	pids=()
	return "$fail"
}

status=0
compare default || status=1
if [ -n "${SMOKE_POSTGRES_DSN:-}" ]; then
	compare postgres || status=1
fi
exit "$status"
