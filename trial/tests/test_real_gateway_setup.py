"""What ``RealGateway`` does around the gateway program. Needs no gateway."""

import pytest

from trial.mock_gateway import MockGateway
from trial.real_gateway import ADMIN_EMAIL, RealGateway, gateway_environment


def test_gateway_gets_no_keys_from_the_shell():
    system = {"PATH": "/bin", "HOME": "/home/x", "TEMP": "t", "SystemRoot": r"C:\Windows"}
    secrets = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_KEY",
        "OPENAI_API_KEY",
        "OPENAI_KEY",
        "MISTRAL_API_KEY",
        "MISTRAL_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "GATEWAY_ADMIN_PASSWORD",
        "GATEWAY_ENCRYPTION_KEY",
        "BIFROST_ENCRYPTION_KEY",
    ]

    env = gateway_environment(system | dict.fromkeys(secrets, "fake-value"), "generated")

    admin = {"GATEWAY_ADMIN_EMAIL": ADMIN_EMAIL, "GATEWAY_ADMIN_PASSWORD": "generated"}
    assert env == system | admin


def test_failed_start_closes_what_was_opened(tmp_path):
    gateway = RealGateway(tmp_path / "no-such-gateway", tmp_path, MockGateway())

    with pytest.raises(FileNotFoundError), gateway:
        pass

    assert gateway._admin.is_closed
    assert gateway._identity_provider._server.socket.fileno() == -1
