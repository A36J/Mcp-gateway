"""How Omnigent gives Pi its gateway key.

Pi runs an ``apiKey`` that starts with ``!`` as a shell command, which fails on
Windows without Git Bash. Patch 0003 avoids that for a key that never changes.
"""

import json
import shlex
import sys
from pathlib import Path

from trial.tests.conftest import KEY

URL = "http://127.0.0.1:9/anthropic"


def pi_configuration(auth_command, tmp_path, monkeypatch):
    """What Omnigent would start Pi with: its environment, arguments and folder."""
    from omnigent.inner.pi_executor import PiExecutor, _build_models_json

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    urls = {"claude": URL}
    executor = PiExecutor(
        cwd=str(tmp_path),
        pi_path=sys.executable,  # Only asked for its version.
        gateway=True,
        gateway_host="http://127.0.0.1:9",
        base_urls_override=urls,
        gateway_auth_command=auth_command,
    )
    models = _build_models_json("http://127.0.0.1:9", "", urls)
    return executor._build_env_and_dir([], 1, "bridge-token", models)


def api_keys(config):
    models = json.loads(Path(config.tmp_dir, "models.json").read_text(encoding="utf-8"))
    return {provider["apiKey"] for provider in models["providers"].values()}


def test_fixed_key_needs_no_shell(tmp_path, monkeypatch):
    key = f"{KEY} $HOME 'quoted'"  # Pi must not expand anything in the key itself.

    config = pi_configuration(f"printf %s {shlex.quote(key)}", tmp_path, monkeypatch)

    [api_key] = api_keys(config)
    assert api_key.startswith("$"), "not read from the environment"
    assert config.env[api_key.removeprefix("$")] == key
    assert KEY not in " ".join(config.extra_args)
    for path in Path(config.tmp_dir).rglob("*"):
        assert not path.is_file() or KEY.encode() not in path.read_bytes(), path


def test_changing_key_is_still_fetched_for_each_request(tmp_path, monkeypatch):
    config = pi_configuration("print-a-fresh-token", tmp_path, monkeypatch)

    [api_key] = api_keys(config)
    assert api_key.startswith("!node ")
    assert "OMNIGENT_PI_GATEWAY_KEY" not in config.env
