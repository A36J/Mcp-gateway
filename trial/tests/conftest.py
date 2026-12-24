from pathlib import Path

import pytest

from trial.mock_gateway import MockGateway

KEY = "sk-bf-test"


@pytest.fixture
def gateway():
    with MockGateway() as mock:
        yield mock


@pytest.fixture
def home(tmp_path: Path) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    return folder
