"""The connector as a program of its own, for the desktop app.

Both sides write JSON objects, one per line. The app starts with ``gateway_url``, ``person``
and ``name``, and the ``port`` and ``token`` of an earlier start if it has them. Then:

- ``{"event": "ready", "url", "token"}`` or ``{"event": "failed", "message"}``.
- ``{"event": "identity_token", "id"}`` asks the app for the person's identity token. It
  answers ``{"id", "token"}``, ``{"id", "sign_in_needed": true}``, or ``{"id",
  "unreachable": true}`` while Keycloak can't be reached: then the connector asks again for a
  while. Only ``{"id"}`` means that something else went wrong.
- ``{"command": "check"}`` makes sure that there is a gateway key:
  ``{"event": "checked", "message", "offline"}``. The message is null or what to tell the
  person, and ``offline`` says whether it is that the gateway or
  the sign-in service can't be reached.
- ``{"command": "sign_out"}`` deletes the key: ``{"event": "signed_out", "warning"}``, with
  null or what to tell the person. The program ends.

It also ends once its standard input closes, so it doesn't outlive the app.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import queue
import sys
import threading
from collections.abc import Callable
from concurrent.futures import Future
from itertools import count
from typing import Any

from connector.keys import KeyStore, SignInNeeded, StoredKey, SystemKeyStore
from connector.server import Connector, KeyUnavailable, SignInUnreachable

logger = logging.getLogger(__name__)

FAILED = "Something went wrong with the gateway key. Try again."
NO_TOKEN = "Your sign-in couldn't be checked. Check your connection, then try again."


class App:
    """The desktop app at the other end of standard input and output."""

    def __init__(self) -> None:
        self._writing = threading.Lock()
        self._ids = count(1)
        self._questions: dict[int, Future[dict]] = {}
        self._changing = threading.Lock()
        self._gone = False

    def tell(self, event: str, **fields: Any) -> None:
        line = json.dumps({"event": event} | fields)
        with self._writing:
            try:
                print(line, flush=True)
            except OSError:
                pass  # The app has gone, and standard input ends the program.

    def tell_later[T](
        self, work: Future[T], described: Callable[[T], dict], failed: T
    ) -> None:
        """Tell the app the result of ``work``, or ``failed`` if it raises."""

        def tell(done: Future[T]) -> None:
            if done.cancelled():
                return
            if problem := done.exception():
                logger.error("The app's request failed: %s", type(problem).__name__)
                self.tell(**described(failed))
            else:
                self.tell(**described(done.result()))

        work.add_done_callback(tell)

    async def identity_token(self) -> str:
        answer: Future[dict] = Future()
        with self._changing:
            if self._gone:
                raise KeyUnavailable(NO_TOKEN)
            number = next(self._ids)
            self._questions[number] = answer
        try:
            self.tell("identity_token", id=number)
            found = await asyncio.wrap_future(answer)
        finally:
            self._questions.pop(number, None)
        if found.get("sign_in_needed"):
            raise SignInNeeded
        if found.get("unreachable"):
            raise SignInUnreachable
        if not isinstance(found.get("token"), str):
            raise KeyUnavailable(NO_TOKEN)
        return found["token"]

    def answered(self, message: dict) -> None:
        with self._changing:
            question = self._questions.pop(message["id"], None)
        if question and question.set_running_or_notify_cancel():
            question.set_result(message)

    def leave(self) -> None:
        """Nobody will answer the open questions."""
        with self._changing:
            self._gone = True
            open_questions = list(self._questions)
        for number in open_questions:
            self.answered({"id": number})


def main(store: KeyStore | None = None) -> int:
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    messages: queue.SimpleQueue[dict | None] = queue.SimpleQueue()
    threading.Thread(target=read_messages, args=[messages.put], daemon=True).start()
    app = App()

    start = messages.get()
    if start is None:
        return 0
    try:
        keys = StoredKey(
            start["gateway_url"],
            app.identity_token,
            person=start["person"],
            name=start["name"],
            store=store or SystemKeyStore(),
        )
        connector = Connector(
            start["gateway_url"], keys, port=start.get("port", 0), token=start.get("token")
        )
        connector.__enter__()
    except Exception as problem:
        # Its text could quote what the app sent.
        logger.error("The connector didn't start: %s", type(problem).__name__)
        app.tell("failed", message="The connection to the gateway couldn't be started.")
        return 1

    try:
        app.tell("ready", url=connector.url, token=connector.token)
        while (message := messages.get()) is not None:
            if "id" in message:
                app.answered(message)
            elif message.get("command") == "check":
                app.tell_later(connector.run(connector.check()), checked, (True, FAILED))
            elif message.get("command") == "sign_out":
                done = connector.run(keys.sign_out())
                app.tell_later(done, signed_out, FAILED)
                done.add_done_callback(lambda _: messages.put(None))
    finally:
        app.leave()
        connector.__exit__(None, None, None)
    return 0


def checked(result: tuple[bool, str | None]) -> dict:
    reached, message = result
    return {"event": "checked", "message": message, "offline": not reached}


def signed_out(warning: str | None) -> dict:
    return {"event": "signed_out", "warning": warning}


def read_messages(put: Callable[[dict | None], None]) -> None:
    """Pass on each message, and None at the end.

    It reads without Python's buffer: ending the program while a thread waits in it is a
    fatal error.
    """
    rest = b""
    while data := os.read(0, 65536):
        *lines, rest = (rest + data).split(b"\n")
        for line in lines:
            try:
                message = json.loads(line)
            except ValueError:
                message = None
            if isinstance(message, dict):
                put(message)
            else:
                logger.warning("The app sent something that isn't a message.")
    put(None)


if __name__ == "__main__":
    sys.exit(main())
