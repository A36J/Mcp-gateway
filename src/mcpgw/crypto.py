"""Symmetric crypto for secrets at rest and sealed session ids.

Both keys are Fernet keys (AES-128-CBC + HMAC-SHA256, authenticated). Each
setting may hold several comma-separated keys: the first encrypts, all
decrypt, so keys can be rotated without downtime.
"""

from __future__ import annotations

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


class CryptoError(Exception):
    pass


def _multi(keys: str, what: str) -> MultiFernet:
    parts = [k.strip() for k in keys.split(",") if k.strip()]
    if not parts:
        raise CryptoError(f"{what} is not configured (generate one with: python -m mcpgw.crypto)")
    return MultiFernet([Fernet(k.encode()) for k in parts])


class Sealer:
    def __init__(self, keys: str, what: str):
        self._f = _multi(keys, what)

    def seal_text(self, text: str) -> str:
        return self._f.encrypt(text.encode()).decode()

    def open_text(self, token: str, ttl: int | None = None) -> str:
        try:
            return self._f.decrypt(token.encode(), ttl=ttl).decode()
        except (InvalidToken, ValueError) as e:
            raise CryptoError("cannot open sealed value") from e

    def seal(self, payload: dict[str, Any]) -> str:
        return self.seal_text(json.dumps(payload, separators=(",", ":")))

    def open(self, token: str, ttl: int | None = None) -> dict[str, Any]:
        return json.loads(self.open_text(token, ttl))


if __name__ == "__main__":
    print(Fernet.generate_key().decode())
