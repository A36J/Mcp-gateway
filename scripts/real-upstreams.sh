#!/usr/bin/env bash
# Build real open-source MCP servers to run behind the gateway in tests
# (`pytest -m real`). Pinned commits, cloned from public GitHub repos:
#
#   modelcontextprotocol/servers     src/everything  reference server, TypeScript SDK v2, dual-era
#   modelcontextprotocol/python-sdk  examples/servers/simple-auth  OAuth AS + protected MCP server (RFC 9728)
#
# Usage: scripts/real-upstreams.sh [DIR]   (default: .real-upstreams; needs git, node 20+, npm, python 3.11+)
set -euo pipefail

DIR="${1:-.real-upstreams}"
SERVERS_SHA=e849e7cd19678b358ec1cd0465a74e122b6443c1
PYTHON_SDK_SHA=77001c96f9507be0f4d009b83210a384a5e08bda

fetch() {  # fetch REPO SHA DEST
  if [ ! -d "$3/.git" ]; then
    git init -q "$3"
    git -C "$3" remote add origin "https://github.com/$1"
  fi
  git -C "$3" fetch -q --depth 1 origin "$2"
  git -C "$3" checkout -q FETCH_HEAD
}

mkdir -p "$DIR"
fetch modelcontextprotocol/servers "$SERVERS_SHA" "$DIR/servers"
(cd "$DIR/servers/src/everything" && npm install --no-audit --no-fund && npm run build)

fetch modelcontextprotocol/python-sdk "$PYTHON_SDK_SHA" "$DIR/python-sdk"
python3 -m venv "$DIR/venv-simple-auth"
"$DIR/venv-simple-auth/bin/pip" install -q "$DIR/python-sdk/examples/servers/simple-auth"

echo "real upstreams ready in $DIR"
