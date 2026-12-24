"""Every request of one session carries that session's ID, so admins can read it as a whole."""

import asyncio
import shutil

import yaml

from trial.mock_gateway import MockGateway
from trial.runner import AGENT_DIR, run_turn
from trial.tests.conftest import KEY

HEADER = "x-bf-session-id"


def test_session_id_on_every_request(gateway, home):
    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home)

    assert result.exit_code == 0, result.output
    first_turn = list(gateway.requests)
    model_requests = [r for r in first_turn if r.path.startswith("/anthropic/v1/messages")]
    mcp_methods = [r.body.get("method") for r in first_turn if r.path == "/mcp"]
    assert len(model_requests) >= 2, result.output
    # Omnigent opens an MCP connection per session, so its setup carries the ID too.
    assert {"initialize", "tools/list", "tools/call"} <= set(mcp_methods)
    session_id = the_session_id(first_turn)

    # A turn started from inside another session has that session's ID in its environment.
    env = {"OMNIGENT_SESSION_ID": "outer-session"}
    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home, env=env)

    assert result.exit_code == 0, result.output
    second_turn = gateway.requests[len(first_turn) :]
    assert the_session_id(second_turn) not in (session_id, "outer-session")


def test_other_mcp_server_gets_no_session_id(gateway, home, tmp_path):
    agent = tmp_path / "agent"
    shutil.copytree(AGENT_DIR, agent)
    with MockGateway() as other:
        server = {"name": "other", "transport": "http", "url": f"{other.url}/mcp"}
        (agent / "tools/mcp/other.yaml").write_text(yaml.safe_dump(server), encoding="utf-8")

        result = run_turn("hello", gateway_url=gateway.url, key=KEY, home=home, agent=agent)

    assert result.exit_code == 0, result.output
    session_id = the_session_id(gateway.requests)
    assert other.requests, result.output
    for request in other.requests:
        assert HEADER not in request.headers, request
        assert session_id not in str(request), request


def test_sessions_on_one_runner_keep_their_own_id(gateway):
    # One runner can serve many sessions, and it pools their MCP connections.
    from omnigent.runner.mcp_manager import RunnerMcpManager, spec_for_session
    from omnigent.spec.types import AgentSpec, MCPServerConfig

    server = MCPServerConfig(
        name="gateway", url=f"{gateway.url}/mcp", headers={HEADER: "${OMNIGENT_SESSION_ID}"}
    )
    agent = AgentSpec(spec_version=1, mcp_servers=[server])
    ids = ["session-a", "session-b"]

    async def call(manager, session_id):
        spec = spec_for_session(agent, session_id)
        await manager.schemas_for(spec)
        await manager.call_tool(spec, "gateway__echo", {"text": session_id}, session_id)

    async def both():
        manager = RunnerMcpManager()
        try:
            await asyncio.gather(*(call(manager, session_id) for session_id in ids))
        finally:
            await manager.shutdown()

    asyncio.run(both())

    calls = [r for r in gateway.requests if r.body.get("method") == "tools/call"]
    assert sorted(r.body["params"]["arguments"]["text"] for r in calls) == ids
    for request in calls:
        assert request.headers[HEADER] == request.body["params"]["arguments"]["text"]
    assert {r.headers.get(HEADER) for r in gateway.requests} == set(ids)


def test_databricks_routes_keep_their_headers():
    from omnigent.inner.pi_executor import _build_models_json

    host = "https://workspace.cloud.databricks.com"
    urls = {"claude": f"{host}/ai-gateway/anthropic", "openai": f"{host}/ai-gateway/codex/v1"}

    config = _build_models_json(
        host,
        "token",
        urls,
        conversation_id="session-a",
        gateway_headers={url: {"x-configured": "1"} for url in urls.values()},
    )

    assert config == _build_models_json(host, "token", urls)


def the_session_id(requests):
    """The one session ID that all of ``requests`` carry."""
    ids = {request.headers.get(HEADER) for request in requests}
    assert len(ids) == 1, [(r.method, r.path, r.headers.get(HEADER)) for r in requests]
    session_id = ids.pop()
    assert session_id
    assert len(session_id) <= 255
    return session_id
