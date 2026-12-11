"""Write a signed catalog feed to a directory. For tests and the dev stack.

This is test tooling, not the feed-publishing tool (out of scope): it writes
the layout FEED_FORMAT.md specifies, so the gateway has something to read.

    python -m mcpgw_mocks.feedgen OUT_DIR VERSION ENTRY.json... [--key KEY_FILE] [--sequence N]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def key_to_b64(key: Ed25519PrivateKey) -> str:
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return base64.b64encode(raw).decode()


def key_from_b64(data: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(data))


def write_version(out: Path, version: str, entries: list[dict[str, Any]]) -> str:
    """Write versions/<v>/catalog.json and return its sha256."""
    body = json.dumps({"schema": 1, "version": version, "entries": entries}, indent=2).encode()
    d = out / "versions" / version
    d.mkdir(parents=True, exist_ok=True)
    (d / "catalog.json").write_bytes(body)
    return hashlib.sha256(body).hexdigest()


def write_index(out: Path, key: Ed25519PrivateKey, *, sequence: int, latest: str,
                versions: dict[str, str], expires_at: str | None = None) -> bytes:
    """Write index.json (+ detached index.json.sig). `versions` maps version -> sha256."""
    now = datetime.now(timezone.utc).isoformat()
    index = {
        "schema": 1,
        "sequence": sequence,
        "generated_at": now,
        "latest": latest,
        **({"expires_at": expires_at} if expires_at else {}),
        "versions": [{"version": v, "sha256": h, "path": f"versions/{v}/catalog.json"} for v, h in versions.items()],
    }
    body = json.dumps(index, indent=2).encode()
    (out / "index.json").write_bytes(body)
    sig = {"alg": "Ed25519", "keyid": public_key_b64(key)[:16], "sig": base64.b64encode(key.sign(body)).decode()}
    (out / "index.json.sig").write_text(json.dumps(sig))
    return body


def build(out: Path, key: Ed25519PrivateKey, version: str, entries: list[dict[str, Any]], *,
          sequence: int = 1, keep: dict[str, str] | None = None) -> dict[str, str]:
    out.mkdir(parents=True, exist_ok=True)
    versions = dict(keep or {})
    versions[version] = write_version(out, version, entries)
    write_index(out, key, sequence=sequence, latest=version, versions=versions)
    return versions


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("version")
    ap.add_argument("entries", nargs="+")
    ap.add_argument("--key", help="file holding a base64 Ed25519 private key (created if missing)")
    ap.add_argument("--sequence", type=int, default=1)
    a = ap.parse_args()
    if a.key and Path(a.key).exists():
        key = key_from_b64(Path(a.key).read_text().strip())
    else:
        key = new_key()
        if a.key:
            Path(a.key).write_text(key_to_b64(key))
    entries = [json.loads(Path(p).read_text()) for p in a.entries]
    build(Path(a.out), key, a.version, entries, sequence=a.sequence)
    print(f"feed written to {a.out}; public key: {public_key_b64(key)}")


if __name__ == "__main__":
    main()
