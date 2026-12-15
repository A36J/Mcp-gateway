#!/usr/bin/env bash
# Fails if the gateway module pins a dependency at a different version than
# upstream's transports module. Upstream code compiled into the gateway must
# see the same library versions it was tested with; bumping a shared library
# is an upstream merge, not a gateway change.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$repo_root/gateway/go.mod" "$repo_root/transports/go.mod" <<'PY'
import re, sys
def requires(path):
    text = open(path).read()
    return {m.group(1): m.group(2) for m in re.finditer(r'^\s*(\S+)\s+(v\S+)(?:\s+//.*)?$', text, re.M)}
gw, up = requires(sys.argv[1]), requires(sys.argv[2])
drift = [(k, up[k], gw[k]) for k in sorted(gw) if k in up and gw[k] != up[k] and "maximhq/bifrost" not in k]
for name, u, g in drift:
    print(f"{name}: upstream {u}, gateway {g}")
if drift:
    print("Pin these to upstream's versions in gateway/go.mod.", file=sys.stderr)
    sys.exit(1)
print("gateway shares every dependency version with upstream")
PY
