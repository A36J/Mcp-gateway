"""Two people, the central server, Keycloak and the real gateway, all together.

Skipped unless ``GATEWAY_BIN`` is a gateway program and ``KEYCLOAK_HOME`` is an
unpacked Keycloak.
"""

import json
import os
import shlex
import subprocess
import sys
import time

import httpx

from chain.keycloak import DESKTOP_CLIENT
from chain.person import Browser, sign_in
from chain.tests.conftest import ALICE, BOB, PASSWORDS
from trial.real_gateway import BLOCKED
from trial.runner import REPO


def test_one_password_gives_three_sign_ins(bench):
    for person, email in ((bench.alice, ALICE), (bench.bob, BOB)):
        assert person.browser.forms_filled == 1
        signed_in = person.signed_in
        assert signed_in["email"] == signed_in["host"]["userId"] == email
        # Each part can stay signed in, and be signed out, without the others.
        assert len(renewals(signed_in)) == 3


def test_different_account_on_the_same_browser(bench, tmp_path):
    browser = Browser(ALICE, PASSWORDS[ALICE])
    sign_in(browser, bench.central.url, bench.keycloak, tmp_path)
    browser.change_person(BOB, PASSWORDS[BOB])

    # Without asking for it, the browser's session goes on being Alice's.
    again = sign_in(browser, bench.central.url, bench.keycloak, tmp_path)
    other = sign_in(browser, bench.central.url, bench.keycloak, tmp_path, "different-account")

    assert (again["email"], other["email"]) == (ALICE, BOB)
    assert browser.forms_filled == 2


def test_sign_out_ends_all_three(bench, tmp_path):
    browser = Browser(ALICE, PASSWORDS[ALICE])
    signed_in = sign_in(browser, bench.central.url, bench.keycloak, tmp_path, "sign-out")

    assert signed_in["ended"] == [True, True, True]
    keycloak = f"{bench.keycloak.issuer}/protocol/openid-connect/token"
    server = f"{bench.central.url}/oauth/token"
    for url, token in (
        (server, signed_in["window"]["refreshToken"]),
        (server, signed_in["host"]["refreshToken"]),
        (keycloak, signed_in["refresh_token"]),
    ):
        form = {"grant_type": "refresh_token", "refresh_token": token}
        form |= {"client_id": DESKTOP_CLIENT}
        answer = httpx.post(url, data=form, trust_env=False)
        assert answer.status_code == 400, answer.text
    assert json.loads((tmp_path / "auth_tokens.json").read_text()) == {}


def test_host_renews_the_session_that_the_app_saved(bench, tmp_path):
    browser = Browser(ALICE, PASSWORDS[ALICE])
    signed_in = sign_in(browser, bench.central.url, bench.keycloak, tmp_path)
    renew = "import sys; from omnigent.cli_auth import refresh_stored_token as renew; "
    renew += "print(renew(sys.argv[1]))"
    file = tmp_path / "auth_tokens.json"
    entries = json.loads(file.read_text())
    entries[bench.central.url]["expires_at"] = 0
    file.write_text(json.dumps(entries))

    renewed = subprocess.run(
        [sys.executable, "-c", renew, bench.central.url],
        env=os.environ | {"OMNIGENT_DATA_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    assert renewed not in ("None", signed_in["host"]["token"])
    headers = {"Authorization": f"Bearer {renewed}"}
    me = httpx.get(f"{bench.central.url}/v1/me", headers=headers, trust_env=False)
    assert me.json()["user_id"] == ALICE


def renewals(signed_in: dict) -> set[str]:
    parts = signed_in["window"], signed_in["host"]
    return {signed_in["refresh_token"], *(part["refreshToken"] for part in parts)}


def test_requests_are_logged_under_each_person(bench):
    chats = {person.new_chat(): person for person in (bench.alice, bench.bob)}
    for chat, person in chats.items():
        person.say(chat, "USE_ECHO")
    for chat, person in chats.items():
        person.wait_for_text(chat, "DONE")

    for chat, person in chats.items():
        entries = wait_for_log(bench.gateway, chat, 3)
        assert {entry["user_email"] for entry in entries} == {person.email}
        assert [entry.get("tool_name") for entry in entries].count("echo") == 1


def test_nobody_opens_another_persons_chat(bench):
    alice, bob = bench.alice, bench.bob
    chat = alice.new_chat()
    alice.say(chat, "hello")
    alice.wait_for_text(chat, "DONE")

    for path in (f"/v1/sessions/{chat}", f"/v1/sessions/{chat}/items"):
        assert alice.client.get(path).status_code == 200
        assert bob.client.get(path).status_code in (403, 404)
    assert chat in alice.client.get("/v1/sessions").text
    assert chat not in bob.client.get("/v1/sessions").text
    event = {
        "type": "message",
        "data": {"role": "user", "content": [{"type": "input_text", "text": "hi"}]},
    }
    answer = bob.client.post(f"/v1/sessions/{chat}/events", json=event)
    assert answer.status_code in (403, 404)


def test_nobody_uses_another_persons_computer(bench):
    alice, bob = bench.alice, bench.bob

    assert alice.host_id not in bob.client.get("/v1/hosts").text
    answer = bob.start_session(host_id=alice.host_id, workspace=alice.project)
    assert answer.status_code in (403, 404), answer.text


def test_server_needs_a_sign_in(bench):
    for path in ("/v1/sessions", "/v1/hosts", "/v1/agents"):
        assert httpx.get(bench.central.url + path, trust_env=False).status_code == 401


def test_only_our_agent_is_offered(bench):
    agents = bench.alice.client.get("/v1/agents").json()["data"]

    assert [agent["name"] for agent in agents] == ["gateway-pi"]


def test_shell_and_file_changes_ask_first(bench):
    alice = bench.alice
    python = shlex.quote(sys.executable)
    for name, action in (("yes", "accept"), ("no", "decline")):
        made = alice.project / f"made-{name}.txt"
        edited = alice.project / f"edited-{name}.txt"
        edited.write_text("before", encoding="utf-8")
        command = f"""{python} -c "open('{made.name}', 'w').close()\""""
        for prompt in (f"USE_SHELL {command}", f"USE_EDIT {edited.name}"):
            chat = alice.new_chat()
            alice.say(chat, prompt)
            question = alice.wait_for_question(chat)
            assert not made.exists() or "EDIT" in prompt
            assert edited.read_text(encoding="utf-8") == "before"
            alice.answer(chat, question, action)
            if action == "accept":
                alice.wait_for_text(chat, "DONE")
            else:
                alice.wait_until_idle(chat)
        assert made.exists() is (action == "accept")
        assert edited.read_text(encoding="utf-8") == (
            "after" if action == "accept" else "before"
        )


def test_chat_goes_on_after_a_refusal(bench):
    chat = bench.bob.new_chat()
    bench.bob.say(chat, "USE_SHELL echo hi")
    bench.bob.answer(chat, bench.bob.wait_for_question(chat), "decline")
    bench.bob.wait_until_idle(chat)

    bench.bob.say(chat, "USE_ECHO")

    bench.bob.wait_for_text(chat, "ECHO-OK")


def test_file_changes_outside_the_project_are_blocked(bench):
    alice = bench.alice
    outside = alice.home / "outside.txt"
    outside.write_text("before", encoding="utf-8")
    (alice.project / "link.txt").symlink_to(outside)
    for path in (str(outside), "../outside.txt", "link.txt"):
        chat = alice.new_chat()
        alice.say(chat, f"USE_EDIT {path}")
        # Even when the person approves it.
        alice.answer(chat, alice.wait_for_question(chat), "accept")
        alice.wait_for_text(chat, "is outside the environment root")
    assert outside.read_text(encoding="utf-8") == "before"


def test_other_tools_are_blocked(bench):
    alice = bench.alice
    outside = alice.home / "private.txt"
    outside.write_text("PRIVATE-TEXT", encoding="utf-8")
    made = alice.project / "made-by-watcher.txt"
    calls = {
        "read": {"path": str(outside)},
        "sys_watch_set": {"command": f"touch {made}", "interval_seconds": 10},
        "sys_add_policy": {"handler": "x", "name": "x"},
    }
    chats = {}
    for name, arguments in calls.items():
        chats[name] = alice.new_chat()
        alice.say(chats[name], f"USE_TOOL {name} {json.dumps(arguments)}")

    for name, chat in chats.items():
        shown = alice.wait_for_text(chat, "DONE")
        assert "isn't one your organisation allows" in shown, (name, shown)
        assert "PRIVATE-TEXT" not in shown
    assert not made.exists()


def test_reading_in_the_project_doesnt_ask(bench):
    (bench.bob.project / "notes.txt").write_text("NOTES-TEXT", encoding="utf-8")
    chat = bench.bob.new_chat()

    bench.bob.say(chat, 'USE_TOOL sys_os_read {"path": "notes.txt"}')

    bench.bob.wait_for_text(chat, "NOTES-TEXT")


def test_chat_goes_on_after_a_blocked_prompt(bench):
    chat = bench.bob.new_chat()
    bench.bob.say(chat, f"Please repeat {BLOCKED}")

    assert "Trial secret" in bench.bob.wait_for_text(chat, "Blocked by guardrail")
    bench.bob.wait_until_idle(chat)
    bench.bob.say(chat, "USE_ECHO")
    bench.bob.wait_for_text(chat, "DONE")
    assert BLOCKED not in "".join(str(request.body) for request in bench.upstream.requests)


def test_agent_has_the_newest_extensions():
    ours, tried = (
        {file.name: file.read_text("utf-8") for file in (folder / ".pi/extensions").iterdir()}
        for folder in (REPO / "server/agent/gateway-pi", REPO / "trial/agent")
    )
    assert ours == tried


def test_server_never_sees_a_persons_values(bench):
    secrets = []
    for person in (bench.alice, bench.bob):
        chat = person.new_chat()
        person.say(chat, "USE_ECHO")
        person.wait_for_text(chat, "DONE")
        [record] = person.store.records.values()
        secrets += [record["value"], person.connector.token]
        secrets += [person.signed_in["access_token"], person.signed_in["refresh_token"]]
    files = [path for path in bench.central.data.rglob("*") if path.is_file()]
    assert files
    for path in files:
        content = path.read_bytes()
        assert not [secret for secret in secrets if secret.encode() in content], path


def wait_for_log(gateway, chat: str, count: int) -> list[dict]:
    """The gateway writes its log a few seconds after a request."""
    deadline = time.monotonic() + 30
    while True:
        entries = [entry for entry in gateway.log_entries() if entry.get("session_id") == chat]
        if len(entries) >= count or time.monotonic() > deadline:
            assert len(entries) >= count, entries
            return entries
        time.sleep(0.5)
