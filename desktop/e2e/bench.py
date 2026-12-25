"""Everything the app needs, for ``app.test.js``: Keycloak, the gateway and the central server.

It prints one line of JSON once all of it runs, and stops when its input ends.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from chain.central import CentralServer, port_for_later
from chain.keycloak import DESKTOP_CLIENT, GATEWAY_CLIENT, Keycloak
from trial.mock_gateway import MockGateway
from trial.real_gateway import RealGateway

ALICE = "alice@trial.test"
BOB = "bob@trial.test"
CAROL = "carol@trial.test"  # Has an account, but no access to the gateway.
PASSWORDS = {email: f"{email.split('@')[0]}-trial-password" for email in (ALICE, BOB, CAROL)}


def main() -> None:
    port = port_for_later()
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="app-bench-")))
        for name in ("keycloak", "gateway", "central"):
            (folder / name).mkdir()
        upstream = stack.enter_context(MockGateway())
        keycloak = stack.enter_context(
            Keycloak(
                Path(os.environ["KEYCLOAK_HOME"]),
                folder / "keycloak",
                PASSWORDS,
                f"http://127.0.0.1:{port}",
            )
        )
        gateway = stack.enter_context(
            RealGateway(
                Path(os.environ["GATEWAY_BIN"]),
                folder / "gateway",
                upstream,
                sign_in_at=(keycloak.issuer, GATEWAY_CLIENT),
                people=(ALICE, BOB),
            )
        )
        central = stack.enter_context(CentralServer(folder / "central", keycloak, port))
        ready = {
            "issuer": keycloak.issuer,
            "clientId": DESKTOP_CLIENT,
            "gatewayUrl": gateway.url,
            "gatewayPid": gateway._process.pid,
            "gatewayPassword": gateway._password,
            "serverUrl": central.url,
            "serverPid": central._process.pid,
            "passwords": PASSWORDS,
        }
        print(json.dumps(ready), flush=True)
        sys.stdin.read()


main()
