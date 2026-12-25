"""The person's gateway key: kept in the operating system's credential store, and renewed."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import secrets
import threading
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import Future
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic
from typing import Any, Protocol
from urllib.parse import quote

import httpx
import keyring
from filelock import AsyncFileLock
from keyring.backends.chainer import ChainerBackend

from connector.server import (
    GatewayUnreachable,
    KeyNotRenewable,
    KeySource,
    KeyUnavailable,
    SignInUnreachable,
)

logger = logging.getLogger(__name__)

RENEW_BEFORE_EXPIRY = timedelta(hours=24)
# After a renewal, or a failed one, a key that hasn't expired is left alone for this many
# seconds. They are counted apart from the clock, which can be set back.
NEXT_RENEWAL_AFTER = 5 * 60
KEYS_PATH = "/api/governance/users/me/client-keys"
TIMEOUT = httpx.Timeout(30, connect=5)
# Seconds that a request waits for the store when it can go on without: to save a new key, or
# to see whether there is a newer one. The system may ask the person first.
STORE_WAIT = 10
# Seconds that a stopping connector waits for a new key under way: as long as one request to
# the gateway may take, and then the saving. The old key is dead by then, so leaving sooner
# could lose the new one. It is only this long if the gateway or the store hardly answers.
FINISH_WAIT = 35 + STORE_WAIT
# Held while a key is made or deleted, by all connectors of this person on this computer:
# a renewal ends the old value at once, so two at a time would leave one with a dead key.
# The file stays empty.
LOCK_FILE = Path.home() / ".gateway-client" / "key.lock"
LOCK_WAIT = 60
# The most characters that the gateway takes as a key's name.
LONGEST_NAME = 100
# The name of the entries in the credential store.
SERVICE = "gateway-client"
# The parts of keyring that use a store of the operating system or the Linux desktop.
# Others may keep the key in a plain file or nowhere, and add-on packages bring more.
SAFE_BACKENDS = {
    "keyring.backends.Windows.WinVaultKeyring",
    "keyring.backends.macOS.Keyring",
    "keyring.backends.SecretService.Keyring",
    "keyring.backends.libsecret.Keyring",
    "keyring.backends.kwallet.DBusKeyring",
    "keyring.backends.kwallet.DBusKeyringKWallet4",
}

# Pi repeats a request when the error has words such as "timeout" or "500": see
# RETRYABLE_PROVIDER_ERROR_PATTERN in its retry.js. These texts must not have any.
SIGN_IN_AGAIN = "Your sign-in has ended. Sign in again."
SIGNED_OUT = "You have signed out. Sign in again."
NO_ANSWER = "The connection to the gateway ended before it gave out a key. Try again."
NO_KEY = (
    "The gateway couldn't give this computer a key. Try again later, or ask your administrator."
)
MESSAGES = {
    "key_disabled": "An administrator disabled this computer's gateway key. "
    "Ask your administrator to enable it again.",
    "no_access_profile": "Your account has no access profile on the gateway. "
    "Ask your administrator for one.",
    "no_role": "Your account has no role on the gateway. Ask your administrator for one.",
    "signin_refused": "The gateway doesn't let your account sign in. "
    "Ask your administrator for access.",
    "too_many_keys": "You already hold the most gateway keys allowed. Sign out on a computer "
    "that you no longer use, or ask your administrator to delete a key.",
    "invalid_token": SIGN_IN_AGAIN,
}


class SignInNeeded(Exception):
    """The person's sign-in has ended, so there is no identity token."""


class KeyStore(Protocol):
    """Keeps records with a key's ``id``, ``value`` and ``expires_at``.

    What ``StoredKey`` passes as ``gateway_url`` also names the kind of key and the person.
    """

    def load(self, gateway_url: str) -> dict | None: ...

    def save(self, gateway_url: str, record: dict) -> None: ...

    def delete(self, gateway_url: str) -> None: ...


class SystemKeyStore:
    """The credential store of Windows, macOS or the Linux desktop.

    Each method raises ``KeyUnavailable`` if there is none, or if it gives no access.
    """

    def load(self, gateway_url: str) -> dict | None:
        text = self._use("get_password", gateway_url)
        try:
            return json.loads(text or "null")
        except ValueError:
            return None

    def save(self, gateway_url: str, record: dict) -> None:
        self._use("set_password", gateway_url, json.dumps(record))

    def delete(self, gateway_url: str) -> None:
        if self._use("get_password", gateway_url) is not None:
            self._use("delete_password", gateway_url)

    def _use(self, method: str, *args: str) -> str | None:
        backend = safe_backend()
        try:
            return getattr(backend, method)(SERVICE, *args)
        except Exception as problem:
            # Its text could quote the key.
            logger.error("The credential store failed: %s", type(problem).__name__)
            raise KeyUnavailable(
                "This computer's credential store didn't give access to the gateway key. "
                "Unlock it or allow the access, then try again."
            ) from None


def safe_backend() -> keyring.backend.KeyringBackend:
    chosen = keyring.get_keyring()
    # Linux may have several stores, which keyring wraps in one.
    for backend in chosen.backends if isinstance(chosen, ChainerBackend) else [chosen]:
        if f"{type(backend).__module__}.{type(backend).__qualname__}" in SAFE_BACKENDS:
            return backend
    raise KeyUnavailable(
        "This computer has no credential store that keeps the gateway key safe. On Linux, "
        "set up GNOME Keyring or KWallet, then start the app again."
    )


class StoredKey(KeySource):
    """A key that the gateway gives to the signed-in person, for this computer.

    ``gateway_url`` must be the address that the ``Connector`` gets too.

    ``identity_token`` returns the person's identity token. It raises ``SignInNeeded`` if the
    sign-in has ended, and ``SignInUnreachable`` if it can't connect to the sign-in service,
    which is then tried again for a while. The ``ConnectError`` and ``ConnectTimeout`` of
    httpx count as that; with another HTTP library, raise it yourself. The connector calls
    ``identity_token`` on its own event loop in its own thread, but ``sign_out`` does so on
    the caller's, so it must not depend on one loop.

    ``person`` is an ID of that person that never changes, such as the token's issuer and
    subject: people who share a computer account each have their own key. ``name`` tells
    the person's computers apart in the gateway's list of keys. The gateway gets it with this
    installation's ID added, so two computers may have the same one.

    Call ``sign_out`` before you end the person's sign-in: it needs a valid identity token to
    delete the key at the gateway. It can wait 60 seconds for another connector, and longer
    while the credential store asks the person something, so don't run it on the thread of
    the app's window. After it, requests get status 400 with "You have signed out", and
    signing in again needs a new ``StoredKey``.
    """

    def __init__(
        self,
        gateway_url: str,
        identity_token: Callable[[], Awaitable[str]],
        *,
        person: str,
        name: str,
        kind: str = "gateway",
        store: KeyStore = SystemKeyStore(),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if not person:
            raise ValueError("The person's ID is empty.")
        self._gateway = gateway_url.rstrip("/")
        self._identity_token = identity_token
        self._name = name
        self._kind = kind
        # A person can hold a key of each kind at the same gateway.
        self._entry = f"{self._gateway}#{kind}#{hashlib.sha256(person.encode()).hexdigest()}"
        self._store = store
        self._clock = clock
        self._record: dict | None = None  # The newest known, even if it couldn't be saved.
        self._dead: set[str] = set()  # Values that the gateway refused or replaced.
        self._next_renewal = -math.inf  # This and the next are times of ``monotonic``.
        self._last_new_key = -math.inf
        self._update: asyncio.Task[dict] | None = None
        self._getting_new_key = False
        self._is_stored = False  # Whether the store has had an entry for this key.
        self._entry_gone = False
        self._told_unsaved = False
        self._signed_out = False

    async def current(self) -> str:
        if self._signed_out:
            raise KeyUnavailable(SIGNED_OUT)
        if self._is_good(self._record):
            return self._record["value"]
        return (await self._updated())["value"]

    async def renewed(self, rejected: str) -> str:
        if (
            self._record
            and self._record["value"] == rejected
            and monotonic() < self._last_new_key + NEXT_RENEWAL_AFTER
        ):
            # A gateway that refuses even a new key would refuse the next one too. But
            # another connector may have replaced this one.
            async with only_one_at_a_time():
                try:
                    found = await asyncio.wait_for(self._find_under_lock(), STORE_WAIT)
                except TimeoutError:
                    found = None
            if found is None or found["value"] == rejected:
                raise KeyNotRenewable("The gateway refused a key that it has just given out.")
            return found["value"]
        self._dead.add(rejected)
        return await self.current()

    async def finish(self) -> None:
        if self._getting_new_key:
            await asyncio.wait([self._update], timeout=FINISH_WAIT)

    async def sign_out(self) -> str | None:
        """Delete the key at the gateway and on this computer. Returns a warning to show,
        if something is left of it."""
        self._signed_out = True
        warnings = []
        async with only_one_at_a_time():
            stored = None
            try:
                stored = await self._load()
            except Exception:
                if self._record is None:
                    warnings.append(
                        "This computer's credential store didn't give access to the gateway "
                        "key, so the gateway couldn't be told to delete it. The key may still "
                        "work. Ask your administrator to delete it."
                    )
            # Two different ones, if the newest couldn't be saved.
            keys = {record["id"]: record for record in (stored, self._record) if record}
            for record in keys.values():
                expiry = expiry_of(record)
                if not await self._deleted_at_gateway(record) and expiry > self._clock():
                    warnings.append(
                        "The gateway couldn't be told to delete this computer's key. "
                        f"The key may still work until {expiry:%Y-%m-%d %H:%M} UTC."
                    )
            self._record = None
            try:
                await in_thread(self._store.delete, self._entry)
            except Exception as problem:
                logger.error("Deleting the stored key failed: %s", type(problem).__name__)
                warnings.append(
                    "The gateway key couldn't be removed from this computer's credential "
                    f'store. Delete the entry "{SERVICE}" there.'
                )
        return " ".join(warnings) or None

    def _is_usable(self, record: dict | None) -> bool:
        return (
            record is not None
            and record["value"] not in self._dead
            and expiry_of(record) > self._clock()
        )

    def _is_good(self, record: dict | None) -> bool:
        """Whether ``record`` can be used without renewing it first."""
        return self._is_usable(record) and (
            expiry_of(record) - self._clock() > RENEW_BEFORE_EXPIRY
            or monotonic() < self._next_renewal
        )

    async def _updated(self) -> dict:
        """A record to use now. All requests that need one at the same time share the work."""
        if self._update is None or self._update.done():
            self._update = asyncio.create_task(self._find_or_renew())
        # A client that leaves must not stop a renewal: the old key is dead by then.
        return await asyncio.shield(self._update)

    async def _find_or_renew(self) -> dict:
        try:
            return await self._find() or await self._renew()
        except Exception as problem:
            if self._signed_out or not self._is_usable(self._record):
                raise
            logger.warning("Renewing the gateway key failed: %s", type(problem).__name__)
            self._next_renewal = monotonic() + NEXT_RENEWAL_AFTER
            return self._record

    async def _find(self) -> dict | None:
        """The stored key, if it is good. Another connector may have renewed it."""
        self._entry_gone = False
        try:
            stored = await self._load()
        except Exception:
            if self._record is None:
                raise
            stored = None
        else:
            self._entry_gone = stored is None and self._is_stored
        if stored and (self._record is None or stored["value"] not in self._dead):
            self._record = stored
        return self._record if self._is_good(self._record) else None

    async def _find_under_lock(self) -> dict | None:
        """As ``_find``. If the entry has gone, the person signed out in another connector.

        That only shows under the lock: some stores replace an entry by deleting it first.
        """
        found = await self._find()
        if self._entry_gone:
            self._signed_out = True
        if self._signed_out:
            raise KeyUnavailable(SIGNED_OUT)
        return found

    async def _load(self) -> dict | None:
        record = checked(await in_thread(self._store.load, self._entry))
        if record:
            self._is_stored = True
        return record

    async def _renew(self) -> dict:
        token = await self._token()
        async with only_one_at_a_time():
            if found := await self._find_under_lock():
                return found
            self._getting_new_key = True
            try:
                old = self._record
                new = await self._ask_for_key(token, old)
                if old:
                    self._dead.add(old["value"])
                self._record = new
                self._last_new_key = monotonic()
                self._next_renewal = self._last_new_key + NEXT_RENEWAL_AFTER
                await self._save(new)
                return new
            finally:
                self._getting_new_key = False

    async def _token(self) -> str:
        try:
            token = await self._identity_token()
        except SignInNeeded:
            raise KeyUnavailable(SIGN_IN_AGAIN) from None
        except (httpx.ConnectError, httpx.ConnectTimeout) as problem:
            raise SignInUnreachable from problem
        # The HTTP library refuses other values too, but quotes them in its log.
        if not re.fullmatch(r"[!-~]+", token):
            raise ValueError("The identity token has characters that a token can't have.")
        return token

    async def _ask_for_key(self, token: str, old: dict | None) -> dict:
        """``old`` renewed. If there is none or the gateway doesn't know it, this computer's
        key at the gateway is renewed, or a new one made."""
        answer = None
        if old:
            answer = await self._ask("POST", f"/{quote(old['id'], safe='')}/renew", token)
        if answer is None or error_code(answer) == "key_not_found":
            # A key that couldn't be saved is still there. Without this, each start would
            # add one.
            answer = await self._ask("GET", "", token)
            if answer.is_success:
                description = {"name": self._full_name(), "kind": self._kind}
                if found := own_key(answer.json()["client_keys"] or [], description):
                    path = f"/{quote(found['id'], safe='')}/renew"
                    answer = await self._ask("POST", path, token)
                else:
                    answer = await self._ask("POST", "", token, description)
        if not answer.is_success:
            code = error_code(answer)
            logger.warning("The gateway gave no key: %s %s", answer.status_code, code)
            raise KeyUnavailable(MESSAGES.get(code, NO_KEY))
        new = checked(answer.json()["client_key"])
        if new is None:
            raise ValueError("The gateway's answer has no complete key.")
        return new

    def _full_name(self) -> str:
        """The name with this installation's ID, as the gateway keeps it."""
        ending = f" ({installation_id()})"
        return (self._name.strip()[: LONGEST_NAME - len(ending)] + ending).strip()

    async def _ask(
        self, method: str, path: str, token: str, body: dict | None = None
    ) -> httpx.Response:
        async with httpx.AsyncClient(
            timeout=TIMEOUT,
            follow_redirects=False,
            trust_env=False,  # As in the connector: the gateway's address only.
            verify=httpx.create_ssl_context(),
        ) as client:
            try:
                return await client.request(
                    method,
                    f"{self._gateway}{KEYS_PATH}{path}",
                    headers={"Authorization": f"Bearer {token}"},
                    json=body,
                )
            except (httpx.ConnectError, httpx.ConnectTimeout) as problem:
                raise GatewayUnreachable from problem
            except httpx.TransportError:
                # If the gateway did renew the key, the next request finds the old one dead
                # and renews it again.
                raise KeyUnavailable(NO_ANSWER) from None

    async def _save(self, record: dict) -> None:
        self._is_stored = False  # Saving may lose the old entry too.
        try:
            await asyncio.wait_for(in_thread(self._save_newest, record), STORE_WAIT)
            return
        except TimeoutError:
            problem = f"isn't saved yet: the store hasn't answered for {STORE_WAIT} seconds"
        except Exception as error:
            problem = f"couldn't be saved ({type(error).__name__})"
        if not self._told_unsaved:
            self._told_unsaved = True
            logger.warning(
                "The new gateway key %s. Until it is in this computer's credential store, it "
                "only works until the app is closed.",
                problem,
            )

    def _save_newest(self, record: dict) -> None:
        """Runs in a thread, and may end long after the request that waited for it."""
        self._store.save(self._entry, record)
        self._is_stored = True
        newest = self._record
        if self._signed_out:
            self._store.delete(self._entry)
        elif newest != record:
            self._store.save(self._entry, newest)

    async def _deleted_at_gateway(self, record: dict) -> bool:
        try:
            token = await self._token()
            answer = await self._ask("DELETE", f"/{quote(record['id'], safe='')}", token)
        except Exception as problem:
            logger.warning("Deleting the key failed: %s", type(problem).__name__)
            return False
        return answer.is_success or error_code(answer) == "key_not_found"


@asynccontextmanager
async def only_one_at_a_time() -> AsyncIterator[None]:
    lock = AsyncFileLock(LOCK_FILE, timeout=LOCK_WAIT, fallback_to_soft=False)
    try:
        LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
        await lock.acquire()
    except (OSError, NotImplementedError) as problem:
        # Going on is better than no key: at worst, another connector has to renew again.
        logger.warning("Going on without the lock for the key: %s", type(problem).__name__)
    try:
        yield
    finally:
        await lock.release()


def installation_id() -> str:
    """Tells this installation's keys from those of the person's other computers and computer
    accounts. It is made at the first use, and isn't secret."""
    file = LOCK_FILE.with_name("installation")
    try:
        known = file.read_text(encoding="ascii")
        if re.fullmatch("[0-9a-f]{8}", known):
            return known
    except (OSError, ValueError):
        pass
    new = secrets.token_hex(4)
    try:
        file.write_text(new, encoding="ascii")
    except OSError as problem:
        # Only a key that the credential store loses isn't found again.
        logger.warning("This installation's ID couldn't be saved: %s", type(problem).__name__)
    return new


def own_key(listed: list[dict], description: dict) -> dict | None:
    """The newest key with this name and kind, or a disabled one if there is no other."""
    return max(
        (key for key in listed if description.items() <= key.items()),
        key=lambda key: (key["is_active"], datetime.fromisoformat(key["created_at"])),
        default=None,
    )


async def in_thread(work: Callable[..., Any], *args: Any) -> Any:
    """``work(*args)``, run in a thread that doesn't keep the program from ending.

    The system may ask the person whether the app can use the credential store, and they
    may leave that unanswered.
    """
    result: Future = Future()
    result.set_running_or_notify_cancel()

    def run() -> None:
        try:
            result.set_result(work(*args))
        except Exception as problem:
            result.set_exception(problem)

    threading.Thread(target=run, name="credential store", daemon=True).start()
    return await asyncio.wrap_future(result)


def checked(record: Any) -> dict | None:
    """The three fields of a key, or None if ``record`` doesn't have them all."""
    try:
        fields = {name: record[name] for name in ("id", "value", "expires_at")}
        expiry_of(fields)
    except (TypeError, KeyError, ValueError):
        return None
    return fields if all(isinstance(value, str) for value in fields.values()) else None


def expiry_of(record: dict) -> datetime:
    return datetime.fromisoformat(record["expires_at"]).astimezone(UTC)


def error_code(answer: httpx.Response) -> str | None:
    try:
        return answer.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return None
