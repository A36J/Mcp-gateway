"""Where the upstream credential comes from: the seam for credential modes.

Only client-held mode is implemented: the client sends the user's upstream
credential in `X-Upstream-Authorization` on every request.

Gateway-held mode (design only, DESIGN.md §Gateway-held mode) would add a
second implementation that looks the credential up by (user, server) in an
encrypted token store and refreshes it when needed. The relay asks a
`CredentialSource` and does not care which mode answered.
"""

from __future__ import annotations

from typing import Any, Protocol

from starlette.requests import Request

from ..auth.inbound import Principal
from ..servers import credential_binding

UPSTREAM_CREDENTIAL_HEADER = "x-upstream-authorization"
CREDENTIAL_BINDING_HEADER = "x-upstream-credential-binding"


class InvalidCredential(ValueError):
    pass


class StaleCredential(Exception):
    """The credential was obtained for an earlier configuration of the server."""


class CredentialSource(Protocol):
    async def credential(self, request: Request, principal: Principal, server: Any) -> str | None:
        """The full value to send upstream (e.g. "Bearer abc"), or None if there is none."""
        ...


class ClientHeldCredentials:
    """Client-held mode: the credential rides on each request."""

    async def credential(self, request: Request, principal: Principal, server: Any) -> str | None:
        value = request.headers.get(UPSTREAM_CREDENTIAL_HEADER)
        if value is None:
            return None
        if not (0 < len(value) <= 16384 and all(32 <= ord(c) < 127 for c in value)):
            raise InvalidCredential("X-Upstream-Authorization has invalid characters")
        # Never forward a token to a configuration it was not obtained for
        # (e.g. the server's URL or sign-in host changed since sign-in).
        if request.headers.get(CREDENTIAL_BINDING_HEADER) != credential_binding(server):
            raise StaleCredential()
        return value
