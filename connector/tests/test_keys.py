"""StoredKey and SystemKeyStore, with a fake gateway that follows the key routes."""

import asyncio
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import httpx
import keyring
import pytest
from filelock import FileLock
from keyring.backend import KeyringBackend
from keyring.backends import chainer, fail, null

from connector import keys as keys_module
from connector.keys import SignInNeeded, SignInUnreachable, StoredKey, SystemKeyStore
from connector.server import Connector, KeyUnavailable
from connector.tests.test_server import (
    MESSAGES,
    Gateway,
    connected,
    reply,
    self_signed,
    unused_port,
)

KEYS = "/api/governance/users/me/client-keys"
TOKEN = "identity-token"
PERSON = "https://login.test alice"
START = datetime(2026, 12, 25, 12, tzinfo=UTC)
INSTALLATION = "0123abcd"
LAPTOP = f"Laptop ({INSTALLATION})"  # The name that the gateway gets for "Laptop".
SIGN_IN_AGAIN = "Your sign-in has ended. Sign in again."


@pytest.fixture(autouse=True)
def folder(monkeypatch, tmp_path):
    """The folder with the lock and the installation's ID."""
    folder = tmp_path / "gateway-client"
    folder.mkdir()
    (folder / "installation").write_text(INSTALLATION)
    monkeypatch.setattr(keys_module, "LOCK_FILE", folder / "key.lock")
    return folder


def entry_of(url, person=PERSON, kind="gateway"):
    """The name of a person's entry in the credential store."""
    return f"{url}#{kind}#{hashlib.sha256(person.encode()).hexdigest()}"


class Clock:
    def __init__(self):
        self.now = START
        self.elapsed = 0.0  # As time.monotonic(), which setting the clock doesn't change.

    def __call__(self):
        return self.now

    def advance(self, **duration):
        self.now += timedelta(**duration)
        self.elapsed += timedelta(**duration).total_seconds()


class MemoryStore:
    def __init__(self):
        self.records = {}
        self.saving_fails = False

    def load(self, gateway_url):
        return self.records.get(gateway_url)

    def save(self, gateway_url, record):
        if self.saving_fails:
            raise OSError(f"can't write {record}")
        self.records[gateway_url] = record

    def delete(self, gateway_url):
        self.records.pop(gateway_url, None)


def about_key(name=LAPTOP, kind="gateway", is_active=True, created_at="2026-12-20T12:00:00Z"):
    return {"name": name, "kind": kind, "is_active": is_active, "created_at": created_at}


class KeyGateway(Gateway):
    """Accepts only the newest value of each key, as the real gateway does."""

    def __init__(self, port=0):
        super().__init__(self.respond, port)
        self.keys = {}  # Each key's ID and present value.
        self.about = {}  # What else the list says about each key.
        self.made = 0
        self.expires_at = START + timedelta(days=7)
        self.problem = None  # A status and code that every key route answers with.
        self.before_answer = lambda: None  # Runs once a renewal has replaced the key.
        self.refuse_all = False

    def respond(self, handler):
        if handler.path.startswith(KEYS):
            self.respond_about_key(handler)
            return
        accepted = {f"Bearer {value}" for value in self.keys.values()}
        if self.refuse_all or handler.headers["Authorization"] not in accepted:
            reply(handler, 401, b'{"error":{"message":"access not found"}}')
        else:
            reply(handler, 200, b"{}")

    def respond_about_key(self, handler):
        assert handler.headers["Authorization"] == f"Bearer {TOKEN}"
        name = handler.path.removeprefix(KEYS).strip("/").removesuffix("/renew")
        if self.problem:
            status, code = self.problem
        elif handler.command == "GET":
            listed = [{"id": key} | self.about[key] for key in self.keys]
            reply(handler, 200, json.dumps({"client_keys": listed}).encode())
            return
        elif name and name not in self.keys:
            status, code = 404, "key_not_found"
        elif handler.command == "DELETE":
            del self.keys[name]
            reply(handler, 200, b'{"message":"Key deleted"}')
            return
        else:
            self.made += 1
            if not name:
                name = f"id-{self.made}"
                self.about[name] = about_key(**json.loads(handler.body))
            value = self.keys[name] = f"sk-bf-{self.made}"
            self.before_answer()
            key = {"id": name, "value": value} | self.about[name]
            key["expires_at"] = self.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")
            status = 200 if handler.path.endswith("/renew") else 201
            reply(handler, status, json.dumps({"client_key": key}).encode())
            return
        error = {"code": code, "message": "the gateway's own text"}
        reply(handler, status, json.dumps({"error": error}).encode())

    def calls(self):
        """The requests about keys, such as ``POST /id-1/renew``."""
        return [
            f"{request.command} {request.path.removeprefix(KEYS)}".strip()
            for request in self.requests
            if request.path.startswith(KEYS)
        ]

    def used(self):
        """The credentials of the other requests."""
        return [
            request.headers["Authorization"].removeprefix("Bearer ")
            for request in self.requests
            if not request.path.startswith(KEYS)
        ]


@pytest.fixture
def gateway():
    with KeyGateway() as fake:
        yield fake


@pytest.fixture
def store():
    return MemoryStore()


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(keys_module, "monotonic", lambda: clock.elapsed)
    return clock


@pytest.fixture
def make(gateway, store, clock):
    """Makes a ``StoredKey`` for the fake gateway."""

    def make(url=gateway.url, token=None, **options):
        async def signed_in():
            return TOKEN

        options = {"person": PERSON, "store": store, "clock": clock, "name": "Laptop"} | options
        return StoredKey(url, token or signed_in, **options)

    return make


@pytest.fixture
def hold(gateway, store):
    """Gives the person a key that has ``left`` to live, and stores it."""

    def hold(left, url=gateway.url):
        gateway.keys["id-0"] = "sk-bf-0"
        gateway.about["id-0"] = about_key()
        expires_at = (START + left).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = {"id": "id-0", "value": "sk-bf-0", "expires_at": expires_at}
        store.records[entry_of(url)] = record

    return hold


async def signed_out_elsewhere():
    raise SignInNeeded(f"refused: {TOKEN}")


def test_without_a_key_one_is_created_and_stored(gateway, store, make):
    key = make()

    async def use():
        return await key.current(), await key.current()

    assert asyncio.run(use()) == ("sk-bf-1", "sk-bf-1")
    assert gateway.calls() == ["GET", "POST"]
    request = gateway.requests[1]
    assert request.path == KEYS
    assert json.loads(request.body) == {"name": LAPTOP, "kind": "gateway"}
    record = {"id": "id-1", "value": "sk-bf-1", "expires_at": "2027-01-01T12:00:00Z"}
    assert store.records == {entry_of(gateway.url): record}


def test_each_kind_of_key_is_stored_apart(gateway, store, make):
    assert asyncio.run(make().current()) == "sk-bf-1"
    assert asyncio.run(make(kind="subscription").current()) == "sk-bf-2"
    assert asyncio.run(make(url=gateway.url + "/").current()) == "sk-bf-1"
    assert json.loads(gateway.requests[3].body)["kind"] == "subscription"


def test_each_person_has_their_own_key(gateway, store, make, hold):
    hold(timedelta(days=5))
    other = "https://login.test bob"
    assert asyncio.run(make(person=other, name="Bob's laptop").current()) == "sk-bf-1"
    assert asyncio.run(make().current()) == "sk-bf-0"
    assert set(store.records) == {entry_of(gateway.url), entry_of(gateway.url, other)}

    # One person's sign-out leaves the other's key alone.
    assert asyncio.run(make(person=other).sign_out()) is None
    assert set(store.records) == {entry_of(gateway.url)}
    assert set(gateway.keys) == {"id-0"}


def test_person_must_be_named(make):
    with pytest.raises(ValueError):
        make(person="")


def test_keys_that_were_not_saved_do_not_pile_up(gateway, store, make):
    gateway.keys = {"id-a": "a", "id-b": "b"}
    gateway.about = {
        "id-a": about_key(kind="subscription"),
        "id-b": about_key(name=f"Desktop ({INSTALLATION})"),
    }
    store.saving_fails = True
    # The gateway takes the spaces off a name.
    used = [asyncio.run(make(name=" Laptop ").current()) for _ in range(5)]
    assert used == [f"sk-bf-{number}" for number in range(1, 6)]
    assert gateway.keys == {"id-a": "a", "id-b": "b", "id-1": "sk-bf-5"}


@pytest.mark.parametrize("another", [False, True])
def test_disabled_key_is_only_picked_if_there_is_no_other(gateway, make, another):
    gateway.keys = {"id-a": "a", "id-b": "b"} if another else {"id-b": "b"}
    gateway.about = {
        "id-a": about_key(),
        "id-b": about_key(is_active=False, created_at="2026-12-21T12:00:00Z"),
    }
    asyncio.run(make().current())
    assert gateway.calls() == ["GET", f"POST /{'id-a' if another else 'id-b'}/renew"]


@pytest.mark.parametrize("newest", ["id-a", "id-b"])
def test_newest_of_several_keys_is_picked_by_its_date(gateway, make, newest):
    gateway.keys = {"id-a": "a", "id-b": "b"}
    # As the gateway writes them: with as many decimals as needed.
    gateway.about = {key: about_key(created_at="2026-12-20T12:00:00Z") for key in gateway.keys}
    gateway.about[newest]["created_at"] = "2026-12-20T12:00:00.123456789Z"
    asyncio.run(make().current())
    assert gateway.calls() == ["GET", f"POST /{newest}/renew"]


def test_installations_with_the_same_name_leave_each_others_key_alone(
    monkeypatch, tmp_path, gateway, make
):
    # Two computers, or two accounts of one person on a computer.
    def current(installation, store):
        monkeypatch.setattr(keys_module, "LOCK_FILE", tmp_path / installation / "key.lock")
        return asyncio.run(make(store=store).current())

    one, other = MemoryStore(), MemoryStore()
    assert current("one", one) == "sk-bf-1"
    assert current("other", other) == "sk-bf-2"
    assert current("one", one) == "sk-bf-1"
    assert gateway.keys == {"id-1": "sk-bf-1", "id-2": "sk-bf-2"}

    # Each still finds its own key when its store has lost it.
    assert current("one", MemoryStore()) == "sk-bf-3"
    assert gateway.keys == {"id-1": "sk-bf-3", "id-2": "sk-bf-2"}


def test_long_name_fits_the_gateways_limit(gateway, make):
    asyncio.run(make(name="ä" * 200).current())
    name = json.loads(gateway.requests[1].body)["name"]
    assert len(name) == 100
    assert name.endswith(f"ä ({INSTALLATION})")


@pytest.mark.parametrize("content", [b"", b"\xff\xfe", b"0123"])
def test_unreadable_installation_id_is_replaced(folder, gateway, make, content):
    (folder / "installation").write_bytes(content)
    asyncio.run(make().current())
    new = (folder / "installation").read_text()
    assert len(new) == 8
    assert json.loads(gateway.requests[1].body)["name"] == f"Laptop ({new})"


def test_key_with_more_than_a_day_left_is_used_as_it_is(gateway, make, hold):
    hold(timedelta(hours=24, seconds=1))
    # Not even a sign-in is needed.
    assert asyncio.run(make(token=signed_out_elsewhere).current()) == "sk-bf-0"
    assert gateway.requests == []


@pytest.mark.parametrize("left", [timedelta(hours=24), timedelta(hours=-24)])
def test_key_with_a_day_or_less_left_is_renewed_first(gateway, store, make, hold, left):
    hold(left)
    assert asyncio.run(make().current()) == "sk-bf-1"
    assert gateway.calls() == ["POST /id-0/renew"]
    assert "sk-bf-0" not in str(gateway.requests[0].headers)
    assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-1"


def test_short_lived_key_is_not_renewed_for_each_request(gateway, clock, make):
    gateway.expires_at = START + timedelta(hours=8)
    key = make()

    async def use():
        return [await key.current() for _ in range(3)]

    assert asyncio.run(use()) == ["sk-bf-1"] * 3
    clock.advance(minutes=5)
    assert asyncio.run(use()) == ["sk-bf-2"] * 3


def test_clock_that_is_set_back_does_not_put_off_a_renewal(gateway, clock, make, hold):
    hold(timedelta(hours=1))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-1"
    clock.advance(minutes=5)
    clock.now -= timedelta(hours=3)
    assert asyncio.run(key.renewed("sk-bf-1")) == "sk-bf-2"
    gateway.expires_at = clock.now + timedelta(hours=8)
    clock.advance(minutes=5)
    assert asyncio.run(key.renewed("sk-bf-2")) == "sk-bf-3"
    clock.advance(minutes=5)
    clock.now -= timedelta(hours=3)
    assert asyncio.run(key.current()) == "sk-bf-4"


@pytest.mark.parametrize("problem", ["refused", "signed out", "offline", "identity provider"])
def test_failed_early_renewal_keeps_the_old_key_for_five_minutes(
    gateway, clock, make, hold, problem
):
    url = f"http://127.0.0.1:{unused_port()}" if problem == "offline" else gateway.url
    hold(timedelta(hours=1), url)
    gateway.problem = (500, None)
    asked = []

    async def token():
        asked.append(problem)
        if problem == "signed out":
            raise SignInNeeded
        if problem == "identity provider":
            raise httpx.ConnectError("offline")
        return TOKEN

    key = make(url, token)
    for tries in (1, 1, 2):
        assert asyncio.run(key.current()) == "sk-bf-0"
        assert len(asked) == tries
        clock.advance(minutes=2, seconds=30)

    clock.advance(hours=1)
    if problem != "offline":  # That one has its own error, tested below.
        with pytest.raises((KeyUnavailable, SignInUnreachable)):
            asyncio.run(key.current())


@pytest.mark.parametrize("path", [MESSAGES, "/mcp"])
@pytest.mark.parametrize("refuse_all", [False, True])
def test_refused_key_is_renewed_once_and_the_request_repeated_once(
    gateway, make, hold, path, refuse_all
):
    hold(timedelta(days=5))
    gateway.keys["id-0"] = "sk-bf-elsewhere"
    gateway.refuse_all = refuse_all
    with connected(gateway.url, make()) as client:
        answer = client.post(path, content=b"hello")

    assert answer.status_code == (401 if refuse_all else 200)
    assert gateway.calls() == ["POST /id-0/renew"]
    assert gateway.used() == ["sk-bf-0", "sk-bf-1"]


@pytest.mark.parametrize("path", [MESSAGES, "/mcp"])
def test_gateway_that_refuses_every_key_gets_one_renewal(gateway, clock, make, hold, path):
    # As /mcp does when the gateway only takes its own OAuth tokens there.
    hold(timedelta(days=5))
    gateway.refuse_all = True
    with connected(gateway.url, make()) as client:
        for _ in range(10):
            answer = client.post(path)
            assert answer.status_code == 401
            assert answer.json() == {"error": {"message": "access not found"}}
        assert gateway.calls() == ["POST /id-0/renew"]
        assert gateway.used() == ["sk-bf-0"] + ["sk-bf-1"] * 10

        clock.advance(minutes=5)
        for _ in range(3):
            assert client.post(path).status_code == 401
        assert gateway.calls() == ["POST /id-0/renew"] * 2


def test_two_connectors_do_not_renew_in_turns_when_every_key_is_refused(gateway, make, hold):
    hold(timedelta(days=5))
    gateway.refuse_all = True
    with connected(gateway.url, make()) as one, connected(gateway.url, make()) as other:
        for _ in range(5):
            assert one.post(MESSAGES).status_code == 401
            assert other.post(MESSAGES).status_code == 401
    assert len(gateway.calls()) == 2  # One each.


def test_new_key_that_another_connector_replaced_is_read_from_the_store(gateway, make, hold):
    hold(timedelta(hours=1))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-1"
    assert asyncio.run(make().renewed("sk-bf-1")) == "sk-bf-2"
    with connected(gateway.url, key) as client:
        assert client.post(MESSAGES).status_code == 200
    assert gateway.calls() == ["POST /id-0/renew"] * 2


def test_key_that_the_gateway_calls_expired_is_renewed_once(gateway, make, hold):
    # As when this computer's clock is slow.
    hold(timedelta(days=5))
    body = b'{"error":{"message":"virtual key has expired"}}'
    accepted = []

    def respond(handler):
        if handler.path.startswith(KEYS):
            gateway.respond_about_key(handler)
        elif handler.headers["Authorization"] in accepted:
            reply(handler, 200, b"{}")
        else:
            reply(handler, 403, body)

    gateway.answer = respond
    with connected(gateway.url, make()) as client:
        for _ in range(3):
            answer = client.post(MESSAGES)
            assert (answer.status_code, answer.content) == (403, body)
        accepted.append("Bearer sk-bf-1")
        assert client.post(MESSAGES).status_code == 200
    assert gateway.calls() == ["POST /id-0/renew"]


@pytest.mark.parametrize("why", ["expired", "refused"])
def test_ten_requests_at_once_renew_the_key_once(gateway, make, hold, why):
    hold(timedelta(days=5) if why == "refused" else timedelta(hours=-1))
    if why == "refused":
        gateway.keys["id-0"] = "sk-bf-elsewhere"
    gateway.before_answer = lambda: time.sleep(0.5)
    with connected(gateway.url, make()) as client, ThreadPoolExecutor(10) as pool:
        answers = list(pool.map(lambda _: client.post(MESSAGES), range(10)))

    assert [answer.status_code for answer in answers] == [200] * 10
    assert gateway.calls() == ["POST /id-0/renew"]


def test_key_unknown_to_the_gateway_is_replaced_by_a_new_one(gateway, store, make, hold):
    hold(timedelta(hours=-1))
    gateway.keys.clear()
    assert asyncio.run(make().current()) == "sk-bf-1"
    assert gateway.calls() == ["POST /id-0/renew", "GET", "POST"]
    assert store.records[entry_of(gateway.url)]["id"] == "id-1"


@pytest.mark.parametrize(
    ("status", "code", "message"),
    [
        (
            409,
            "key_disabled",
            "An administrator disabled this computer's gateway key. "
            "Ask your administrator to enable it again.",
        ),
        (
            403,
            "no_access_profile",
            "Your account has no access profile on the gateway. Ask your administrator for one.",
        ),
        (
            403,
            "no_role",
            "Your account has no role on the gateway. Ask your administrator for one.",
        ),
        (
            401,
            "signin_refused",
            "The gateway doesn't let your account sign in. Ask your administrator for access.",
        ),
        (
            409,
            "too_many_keys",
            "You already hold the most gateway keys allowed. Sign out on a computer that you "
            "no longer use, or ask your administrator to delete a key.",
        ),
        (401, "invalid_token", SIGN_IN_AGAIN),
        (None, "SignInNeeded", SIGN_IN_AGAIN),
        (
            500,
            None,
            "The gateway couldn't give this computer a key. "
            "Try again later, or ask your administrator.",
        ),
    ],
)
@pytest.mark.parametrize("why", ["expired", "refused"])
def test_refused_renewal_tells_the_person_what_to_do(
    caplog, gateway, make, hold, status, code, message, why
):
    caplog.set_level(1)
    hold(timedelta(days=5) if why == "refused" else timedelta(hours=-1))
    gateway.keys["id-0"] = "sk-bf-elsewhere"
    gateway.problem = (status, code)
    token = signed_out_elsewhere if status is None else None
    with connected(gateway.url, make(token=token)) as client:
        answer = client.post(MESSAGES)

    assert answer.status_code == 400
    error = {"type": "invalid_request_error", "message": message}
    assert answer.json() == {"type": "error", "error": error}
    assert gateway.calls() == ([] if status is None else ["POST /id-0/renew"])
    assert gateway.used() == (["sk-bf-0"] if why == "refused" else [])
    assert TOKEN not in caplog.text
    assert "sk-bf-" not in caplog.text


@pytest.mark.parametrize("why", ["due", "refused"])
def test_key_renewed_by_another_connector_is_taken_from_the_store(gateway, store, make, hold, why):
    hold(timedelta(days=2))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-0"

    other = make()
    assert asyncio.run(other.renewed("sk-bf-0")) == "sk-bf-1"
    if why == "due":
        key._clock.advance(days=1, hours=1)
        assert asyncio.run(key.current()) == "sk-bf-1"
    else:
        assert asyncio.run(key.renewed("sk-bf-0")) == "sk-bf-1"
    assert gateway.calls() == ["POST /id-0/renew"]


def test_two_connectors_at_once_renew_the_key_once(gateway, make, hold):
    hold(timedelta(hours=-1))
    gateway.before_answer = lambda: time.sleep(0.5)

    async def both():
        return await asyncio.gather(make().current(), make().current())

    assert asyncio.run(both()) == ["sk-bf-1", "sk-bf-1"]
    assert gateway.calls() == ["POST /id-0/renew"]


@pytest.mark.parametrize("problem", ["no folder", "never free"])
def test_without_the_lock_there_is_a_key_all_the_same(
    monkeypatch, folder, gateway, make, problem
):
    if problem == "no folder":
        (folder / "file").touch()
        monkeypatch.setattr(keys_module, "LOCK_FILE", folder / "file" / "key.lock")
        assert asyncio.run(make().current()) == "sk-bf-1"
    else:
        monkeypatch.setattr(keys_module, "LOCK_WAIT", 0.5)
        with FileLock(keys_module.LOCK_FILE):
            assert asyncio.run(make().current()) == "sk-bf-1"


def test_key_that_cannot_be_saved_is_used_and_told_about_once(caplog, clock, store, make, hold):
    caplog.set_level(1)
    hold(timedelta(hours=1))
    store.saving_fails = True
    key = make()

    async def use():
        # The store still has the first key, which must not come back.
        first = [await key.current(), await key.current()]
        clock.advance(minutes=5)
        return first + [await key.renewed("sk-bf-1"), await key.current()]

    assert asyncio.run(use()) == ["sk-bf-1", "sk-bf-1", "sk-bf-2", "sk-bf-2"]
    [warning] = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert "couldn't be saved" in warning.getMessage()
    assert "sk-bf-" not in caplog.text


def test_store_that_hangs_while_saving_does_not_hold_requests(
    caplog, monkeypatch, gateway, store, make, hold
):
    monkeypatch.setattr(keys_module, "STORE_WAIT", 0.5)
    hold(timedelta(hours=-1))
    answered = threading.Event()
    store.save = lambda *args: answered.wait(30)
    started = time.monotonic()
    with connected(gateway.url, make()) as client:
        assert client.post(MESSAGES).status_code == 200
        assert client.post(MESSAGES).status_code == 200
    assert time.monotonic() - started < 5
    answered.set()
    assert gateway.calls() == ["POST /id-0/renew"]
    [warning] = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert "isn't saved yet" in warning.getMessage()


@pytest.fixture
def save_late(monkeypatch, store):
    """Makes the store's first save outlast the wait. Calling it lets that save complete."""
    monkeypatch.setattr(keys_module, "STORE_WAIT", 0.3)
    answered = threading.Event()
    threads = []
    save = store.save

    def slow_save(entry, record):
        if not threads:
            threads.append(threading.current_thread())
            answered.wait(30)
        save(entry, record)

    def complete():
        answered.set()
        threads[0].join(10)
        assert not threads[0].is_alive()

    store.save = slow_save
    yield complete
    answered.set()


def test_sign_out_elsewhere_counts_after_a_late_save(gateway, clock, store, make, hold, save_late):
    hold(timedelta(hours=-1))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-1"
    save_late()
    assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-1"
    assert asyncio.run(make().sign_out()) is None

    clock.advance(minutes=5)
    calls = gateway.calls()
    with pytest.raises(KeyUnavailable, match="You have signed out"):
        asyncio.run(key.renewed("sk-bf-1"))
    assert gateway.calls() == calls
    assert gateway.keys == {}


def test_late_save_does_not_replace_a_newer_key(gateway, clock, store, make, hold, save_late):
    hold(timedelta(hours=-1))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-1"
    clock.advance(minutes=5)
    assert asyncio.run(key.renewed("sk-bf-1")) == "sk-bf-2"
    save_late()
    assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-2"


def test_late_save_does_not_undo_a_sign_out(store, make, hold, save_late):
    hold(timedelta(hours=-1))
    key = make()
    assert asyncio.run(key.current()) == "sk-bf-1"
    assert asyncio.run(key.sign_out()) is None
    save_late()
    assert store.records == {}


def test_store_that_hangs_while_reading_does_not_hold_a_refusal(
    monkeypatch, gateway, store, make, hold
):
    monkeypatch.setattr(keys_module, "STORE_WAIT", 0.5)
    hold(timedelta(hours=-1))
    gateway.refuse_all = True
    answered = threading.Event()
    with connected(gateway.url, make()) as client:
        assert client.post(MESSAGES).status_code == 401
        store.load = lambda entry: answered.wait(30)
        started = time.monotonic()
        assert client.post(MESSAGES).status_code == 401
        assert time.monotonic() - started < 5
    answered.set()
    assert gateway.calls() == ["POST /id-0/renew"]


def test_renewal_is_finished_and_stored_after_the_client_leaves(gateway, store, make, hold):
    hold(timedelta(hours=-1))
    gateway.before_answer = lambda: time.sleep(1.5)
    with connected(gateway.url, make()) as client:
        with pytest.raises(httpx.ReadTimeout):
            client.post(MESSAGES, timeout=0.7)
        assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-0"
        deadline = time.monotonic() + 10
        while store.records[entry_of(gateway.url)]["value"] == "sk-bf-0":
            assert time.monotonic() < deadline
            time.sleep(0.05)
    assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-1"


def test_renewal_is_finished_and_stored_after_the_connector_stops(gateway, store, make, hold):
    hold(timedelta(hours=-1))
    renewing = threading.Event()

    def slowly():
        renewing.set()
        time.sleep(7)

    gateway.before_answer = slowly
    with ThreadPoolExecutor(1) as pool:
        with Connector(gateway.url, make()) as connector:
            # Not with ``connected``: it closes the client before the connector stops, and on
            # macOS a thread that waits for a socket closed that way isn't woken.
            asking = pool.submit(
                httpx.post,
                connector.url + MESSAGES,
                headers={"Authorization": f"Bearer {connector.token}"},
                timeout=30,
                trust_env=False,
            )
            assert renewing.wait(10)
        assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-1"
        # The client was told when the connector stopped.
        assert isinstance(asking.exception(1), httpx.TransportError)


def test_question_from_the_credential_store_does_not_hold_up_leaving(store, make):
    # macOS can ask the person for access, and they may not answer.
    asked, answered = threading.Event(), threading.Event()

    def load(gateway_url):
        asked.set()
        answered.wait(30)

    store.load = load
    pool = ThreadPoolExecutor(1)
    with connected("http://127.0.0.1:1", make()) as client:
        pool.submit(client.post, MESSAGES)
        assert asked.wait(10)
        left = time.monotonic()
    # Nothing was asked of the gateway, so nothing can be lost.
    assert time.monotonic() - left < 3
    answered.set()


def test_expired_key_and_offline_gateway_give_the_offline_error(make, hold):
    address = f"127.0.0.1:{unused_port()}"
    url = f"http://{address}"
    hold(timedelta(hours=-1), url)
    started = time.monotonic()
    with connected(url, make(url), connect_wait=4) as client:
        for _ in range(3):  # They share the wait.
            answer = client.post(MESSAGES)
            assert answer.status_code == 400
            assert answer.json()["error"]["message"].startswith(
                f"Can't reach the gateway at {address}."
            )
    # Without sharing it would be 12. Each request does try once, and Windows takes 2 s to
    # report a refused connection.
    assert 3 < time.monotonic() - started < 11


def test_expired_key_is_renewed_after_a_short_outage(make, hold):
    # As when a computer wakes up and has no network yet.
    port = unused_port()
    url = f"http://127.0.0.1:{port}"
    hold(timedelta(hours=-1), url)
    late = []

    def start():
        gateway = KeyGateway(port)
        gateway.keys["id-0"] = "sk-bf-0"
        gateway.about["id-0"] = {}
        late.append(gateway.__enter__())

    timer = threading.Timer(1.5, start)
    timer.start()
    with connected(url, make(url)) as client:
        try:
            assert client.post(MESSAGES).status_code == 200
        finally:
            timer.join()
            late[0].__exit__()
    assert late[0].calls() == ["POST /id-0/renew"]


@pytest.mark.parametrize("problem", [httpx.ConnectError, httpx.ConnectTimeout, SignInUnreachable])
@pytest.mark.parametrize("why", ["expired", "refused"])
def test_sign_in_service_that_comes_back_goes_unnoticed(gateway, make, hold, problem, why):
    # As when a computer wakes up: the identity token has to be renewed too.
    hold(timedelta(days=5) if why == "refused" else timedelta(hours=-1))
    gateway.keys["id-0"] = "sk-bf-elsewhere"
    back = time.monotonic() + 1.5

    async def token():
        if time.monotonic() < back:
            raise problem("no network")
        return TOKEN

    with connected(gateway.url, make(token=token)) as client:
        assert client.post(MESSAGES).status_code == 200
    assert time.monotonic() > back
    assert gateway.calls() == ["POST /id-0/renew"]


@pytest.mark.parametrize("problem", [httpx.ConnectError, SignInUnreachable])
def test_sign_in_service_that_stays_away_has_its_own_error(caplog, gateway, make, hold, problem):
    hold(timedelta(hours=-1))

    async def token():
        raise problem(f"refused: {TOKEN}")

    started = time.monotonic()
    with connected(gateway.url, make(token=token), connect_wait=2) as client:
        for _ in range(3):  # They share the wait.
            answer = client.post(MESSAGES)
            assert answer.status_code == 400  # Pi doesn't repeat it.
            message = (
                "Can't reach the sign-in service. "
                "Check your connection, or ask your administrator whether it is running."
            )
            error = {"type": "invalid_request_error", "message": message}
            assert answer.json() == {"type": "error", "error": error}
    assert 1.5 < time.monotonic() - started < 5
    assert gateway.requests == []
    assert TOKEN not in caplog.text


def test_untrusted_sign_in_service_is_not_taken_for_the_gateway(tmp_path, gateway, make, hold):
    hold(timedelta(hours=-1))
    with Gateway() as service:
        service.server.socket = self_signed(tmp_path).wrap_socket(
            service.server.socket, server_side=True
        )

        async def token():
            async with httpx.AsyncClient(trust_env=False) as client:
                await client.get(service.url.replace("http:", "https:"))

        with connected(gateway.url, make(token=token), connect_wait=20) as client:
            started = time.monotonic()
            answer = client.post(MESSAGES)
            assert time.monotonic() - started < 5

    assert answer.status_code == 400
    assert answer.json()["error"]["message"] == (
        "The sign-in service has a certificate that this computer doesn't trust. "
        "Ask your administrator."
    )


def test_sign_out_deletes_the_key_everywhere(gateway, store, make, hold):
    hold(timedelta(days=5))
    key = make()

    async def use():
        await key.current()
        return await key.sign_out()

    assert asyncio.run(use()) is None
    assert gateway.calls() == ["DELETE /id-0"]
    assert store.records == {}
    # A request that is still coming in must not create another key.
    with connected(gateway.url, key) as client:
        answer = client.post(MESSAGES)
    assert answer.json()["error"]["message"] == "You have signed out. Sign in again."
    assert gateway.calls() == ["DELETE /id-0"]


@pytest.mark.parametrize("problem", ["offline", "refused", "signed out"])
def test_sign_out_warns_when_the_key_may_still_work(gateway, store, make, hold, problem):
    url = f"http://127.0.0.1:{unused_port()}" if problem == "offline" else gateway.url
    hold(timedelta(days=5), url)
    gateway.problem = (500, None)
    key = make(url, signed_out_elsewhere if problem == "signed out" else None)
    assert asyncio.run(key.sign_out()) == (
        "The gateway couldn't be told to delete this computer's key. "
        "The key may still work until 2026-12-30 12:00 UTC."
    )
    assert store.records == {}


@pytest.mark.parametrize("in_memory", [False, True])
def test_sign_out_without_access_to_the_stored_key(gateway, store, make, hold, in_memory):
    hold(timedelta(days=5))
    key = make()
    if in_memory:
        asyncio.run(key.current())

    def load(entry):
        raise OSError("locked")

    store.load = load
    warning = asyncio.run(key.sign_out())
    if in_memory:
        assert warning is None
        assert gateway.keys == {}
    else:
        assert warning == (
            "This computer's credential store didn't give access to the gateway key, so the "
            "gateway couldn't be told to delete it. The key may still work. Ask your "
            "administrator to delete it."
        )
    assert store.records == {}


@pytest.mark.parametrize("why", ["refused", "refused at once", "due"])
def test_sign_out_in_another_connector_counts_here_too(gateway, clock, make, hold, why):
    hold(timedelta(hours=1) if why == "refused at once" else timedelta(days=5))
    key = make()
    asyncio.run(key.current())
    assert asyncio.run(make().sign_out()) is None
    calls = gateway.calls()

    if why == "due":
        clock.advance(days=4, hours=1)
    with connected(gateway.url, key) as client:
        for _ in range(2):
            answer = client.post(MESSAGES)
            assert answer.status_code == 400
            message = "You have signed out. Sign in again."
            assert answer.json()["error"]["message"] == message
    assert gateway.calls() == calls
    assert gateway.keys == {}


def test_entry_that_is_being_replaced_is_not_a_sign_out(gateway, clock, store, make, hold):
    # keyring replaces an entry on macOS by deleting it first.
    hold(timedelta(hours=25))
    key = make()
    asyncio.run(key.current())
    clock.advance(hours=2)
    record = store.records.pop(entry_of(gateway.url))
    lock = FileLock(keys_module.LOCK_FILE)
    lock.acquire()

    def replaced():
        store.records[entry_of(gateway.url)] = record
        lock.release()

    timer = threading.Timer(1, replaced)
    timer.start()
    assert asyncio.run(key.current()) == "sk-bf-1"
    timer.join()


def test_entry_lost_while_saving_is_not_a_sign_out(gateway, clock, store, make, hold):
    hold(timedelta(hours=1))
    key = make()

    def save(entry, record):
        store.records.pop(entry, None)
        raise OSError("full")

    store.save = save
    assert asyncio.run(key.current()) == "sk-bf-1"
    clock.advance(days=6, hours=1)
    assert asyncio.run(key.current()) == "sk-bf-2"


def test_sign_out_without_anything_to_delete(gateway, store, make, hold):
    assert asyncio.run(make().sign_out()) is None
    hold(timedelta(days=5))
    gateway.keys.clear()  # The gateway has deleted it already.
    assert asyncio.run(make().sign_out()) is None
    assert store.records == {}


def test_sign_out_says_when_the_key_stays_on_the_computer(store, make, hold):
    def delete(gateway_url):
        raise OSError("locked")

    hold(timedelta(days=5))
    store.delete = delete
    assert "couldn't be removed from this computer" in asyncio.run(make().sign_out())


def test_sign_out_waits_for_a_renewal_and_deletes_its_key(gateway, store, make, hold):
    hold(timedelta(hours=-1))
    renewing = threading.Event()

    def slowly():
        renewing.set()
        time.sleep(1)

    gateway.before_answer = slowly
    key = make()
    with connected(gateway.url, key) as client, ThreadPoolExecutor(1) as pool:
        pool.submit(client.post, MESSAGES)
        assert renewing.wait(10)
        # From another thread and event loop than the connector's.
        assert asyncio.run(key.sign_out()) is None
    assert gateway.keys == {}
    assert store.records == {}


# The operating system's own store.

WITHOUT_STORE = (
    "This computer has no credential store that keeps the gateway key safe. On Linux, set up "
    "GNOME Keyring or KWallet, then start the app again."
)


@pytest.fixture
def backend():
    """Sets keyring's backend for one test."""
    before = keyring.get_keyring()
    yield keyring.set_keyring
    keyring.set_keyring(before)


class PlaintextKeyring(KeyringBackend):
    priority = 1

    def get_password(self, service, username):
        return None

    def set_password(self, service, username, password):
        raise AssertionError("the key was handed to a store that doesn't protect it")


@pytest.mark.parametrize("unsafe", [PlaintextKeyring, null.Keyring, fail.Keyring])
@pytest.mark.parametrize("chained", [False, True])
def test_store_that_does_not_protect_the_key_is_refused(backend, monkeypatch, unsafe, chained):
    if chained:
        monkeypatch.setattr(chainer.ChainerBackend, "backends", [unsafe()])
        backend(chainer.ChainerBackend())
    else:
        backend(unsafe())
    store = SystemKeyStore()
    for use in (
        lambda: store.load("https://gateway.test"),
        lambda: store.save("https://gateway.test", {"value": "sk-bf-test"}),
        lambda: store.delete("https://gateway.test"),
    ):
        with pytest.raises(KeyUnavailable) as refusal:
            use()
        assert str(refusal.value) == WITHOUT_STORE


def test_without_a_store_no_key_is_created(backend, gateway, make):
    backend(null.Keyring())
    with connected(gateway.url, make(store=SystemKeyStore())) as client:
        answer = client.post(MESSAGES)
    assert answer.status_code == 400
    assert answer.json()["error"]["message"] == WITHOUT_STORE
    assert gateway.requests == []


def test_problem_with_the_store_is_told_without_its_text(backend, monkeypatch):
    class Locked(PlaintextKeyring):
        def set_password(self, service, username, password):
            raise RuntimeError(f"can't store {password}")

    monkeypatch.setattr(keys_module, "SAFE_BACKENDS", {f"{__name__}.{Locked.__qualname__}"})
    backend(Locked())
    with pytest.raises(KeyUnavailable) as problem:
        SystemKeyStore().save("https://gateway.test", {"value": "sk-bf-test"})
    assert str(problem.value) == (
        "This computer's credential store didn't give access to the gateway key. "
        "Unlock it or allow the access, then try again."
    )


@pytest.mark.skipif(sys.platform != "linux", reason="Windows and macOS always have a store")
def test_linux_without_a_credential_service_says_so():
    program = "from connector.keys import SystemKeyStore; SystemKeyStore().load('https://x.test')"
    env = {name: value for name, value in os.environ.items() if not name.startswith("PYTHON_K")}
    env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nowhere"
    result = subprocess.run(
        [sys.executable, "-c", program], env=env, capture_output=True, text=True, timeout=60
    )
    assert WITHOUT_STORE in result.stderr


@pytest.mark.skipif(sys.platform == "linux", reason="Linux may have no store, or ask the person")
def test_system_store_keeps_a_key():
    store = SystemKeyStore()
    url = f"https://{uuid.uuid4()}.test"
    other = f"{url}#subscription"
    # As long as they get: two at once, each replaced once.
    records = [
        {
            "id": str(uuid.uuid4()),
            "value": f"sk-bf-{uuid.uuid4()}",
            "expires_at": "2027-01-01T12:00:00Z",
        }
        for _ in range(3)
    ]
    try:
        assert store.load(url) is None
        store.save(url, records[0])
        store.save(other, records[1])
        store.save(url, records[2])
        assert store.load(url) == records[2]
        assert store.load(other) == records[1]
    finally:
        store.delete(url)
        store.delete(other)
    assert store.load(url) is None
    assert store.load(other) is None
    store.delete(url)  # Nothing there: no problem.


@pytest.mark.parametrize(
    "record", [None, {}, {"id": "id-0", "value": "sk-bf-0", "expires_at": "soon"}, "text"]
)
def test_unreadable_record_is_replaced(gateway, store, make, record):
    store.records[entry_of(gateway.url)] = record
    assert asyncio.run(make().current()) == "sk-bf-1"
    assert store.records[entry_of(gateway.url)]["value"] == "sk-bf-1"
