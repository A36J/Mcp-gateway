"""One bench for all the tests: starting Keycloak and the gateway takes most of a minute."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import ExitStack
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import pytest

from chain.central import CentralServer
from chain.keycloak import GATEWAY_CLIENT, Keycloak
from chain.person import Person
from trial.mock_gateway import MockGateway
from trial.real_gateway import RealGateway, _free_port

ALICE = "alice@trial.test"
BOB = "bob@trial.test"
PASSWORDS = {ALICE: "alice-trial-password", BOB: "bob-trial-password"}


@dataclass
class Bench:
    upstream: MockGateway
    keycloak: Keycloak
    gateway: RealGateway
    central: CentralServer
    alice: Person
    bob: Person


@pytest.fixture(scope="session")
def bench(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Bench]:
    if missing := {"GATEWAY_BIN", "KEYCLOAK_HOME"} - os.environ.keys():
        pytest.skip(f"{' and '.join(sorted(missing))} not set")
    # Keycloak has to know the server's address, and the server Keycloak's.
    port = _free_port()
    with ExitStack() as stack:
        upstream = stack.enter_context(MockGateway())
        keycloak = stack.enter_context(
            Keycloak(
                Path(os.environ["KEYCLOAK_HOME"]),
                tmp_path_factory.mktemp("keycloak"),
                PASSWORDS,
                f"http://127.0.0.1:{port}",
            )
        )
        gateway = stack.enter_context(
            RealGateway(
                Path(os.environ["GATEWAY_BIN"]),
                tmp_path_factory.mktemp("gateway"),
                upstream,
                sign_in_at=(keycloak.issuer, GATEWAY_CLIENT),
                people=tuple(PASSWORDS),
            )
        )
        central = stack.enter_context(
            CentralServer(tmp_path_factory.mktemp("central"), keycloak, port)
        )
        people = [
            stack.enter_context(
                Person(
                    email,
                    password,
                    tmp_path_factory.mktemp(email.split("@")[0]),
                    central,
                    gateway.url,
                    keycloak,
                )
            )
            for email, password in PASSWORDS.items()
        ]
        yield Bench(upstream, keycloak, gateway, central, *people)
