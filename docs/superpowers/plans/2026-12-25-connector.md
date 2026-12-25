# Gateway Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A blocked prompt doesn't block the ones after it, an offline gateway gives a clear error in seconds, and the agent never holds the gateway key, which renews itself.

**Architecture:** A small program on the person's own computer, the connector, sits between Omnigent and the gateway. Agents get its local address and a random local token; it swaps the token for the real gateway key, renews the key before it expires, and turns an unreachable gateway into one clear error that Pi doesn't retry. Recovery after a blocked prompt is a Pi extension shipped in the agent bundle, because only Pi can edit its own conversation.

**Tech Stack:** Python 3.12, Starlette, uvicorn and httpx (Omnigent 0.27.0 already installs all three), `keyring`, one TypeScript or JavaScript Pi extension, pytest.

**Spec:** approved by the owner on 2026-12-25 as three improvements: "Recover after a blocked prompt", "Show a clear error quickly when the gateway is offline", "Protect and renew the gateway key. Programs the agent starts can read it, and it expires after 7 days without the client picking up a new one." Known facts are in `docs/trial-result.md`.

**Considered and rejected:** patching Omnigent for each problem (retry budget, headless error text, key refresh through a shell command that fails on Windows without Git Bash). That is three more patches to carry on every Omnigent release, and Pi would still hold the key.

## Global Constraints

- Omnigent is pinned to 0.27.0 and Pi to 1.11.0. `DO_NOT_TRACK=1` is set for every Omnigent run.
- Everything works on Windows, macOS and Linux.
- The connector listens on 127.0.0.1 only, on a free port, and answers only requests that carry its token. The token is random (at least 32 bytes from `secrets`), new at each start, and compared in constant time.
- It forwards only to the one gateway address it was started with, and only `/anthropic/`, `/mcp` and `/health`. It never follows redirects.
- The gateway key never appears in an agent's environment, an argument list, a log line, an error message or a file. The operating system's credential store is the only place it is kept.
- No real key is committed. Tests use the fake key `sk-bf-test`.
- The gateway's code isn't changed. Its routes are in the project's `client-routes-v1.md`, section 1.
- A person's Claude or ChatGPT login never passes through the connector. Claude Code keeps talking to the gateway directly.

## Review Focus

1. The gateway drops for a few seconds, then returns: the turn succeeds without the person noticing.
2. The key expires while the computer sleeps: the first request after waking renews it and succeeds.
3. Two requests find the key expired at the same moment: one renewal happens, and both succeed.
4. The person's sign-in has ended, so renewal is refused: the error says to sign in again, and nothing loops.
5. A tool result, not the prompt, contains the blocked text: the conversation still recovers.

### Task 1: The connector, with a clear offline error

**Files:**
- Create: `connector/__init__.py`, `connector/server.py`, `connector/tests/test_server.py`
- Modify: `trial/runner.py`, `trial/agent/tools/mcp/gateway.yaml` if needed, `trial/tests/test_failures.py`, `trial/tests/test_pi_gateway.py`, `requirements.txt`, `docs/trial-result.md`, `.github/workflows/trial.yml` (run `connector` tests too)
- Delete: `patches/0002-pi-gateway-headers.patch`, if the connector adding `x-bf-mcp-include-clients: none` to `/anthropic/` requests makes it unnecessary (never on `/mcp`)

**Interfaces:**
- Produces: `KeySource`, a protocol with `async def current(self) -> str` and `async def renewed(self, rejected: str) -> str`. `rejected` is the key the gateway refused. `FixedKey(value: str)` implements it; its `renewed` raises `KeyUnavailable(message)`.
- Produces: `Connector(gateway_url: str, keys: KeySource, *, connect_wait: float = 10)`, a synchronous context manager that runs the server in a thread, with `url: str` and `token: str`.
- `run_turn` keeps its signature. It starts a `Connector(gateway_url, FixedKey(key))` for the turn and gives Omnigent only the connector's address and token.

- [ ] **Step 1:** Write failing server tests against a small in-process gateway:
  - a request with the token reaches the gateway with `Authorization: Bearer sk-bf-test`, the same body, path, query and other headers, and without the token anywhere;
  - no token or a wrong one gets 401, and nothing reaches the gateway;
  - paths outside the three allowed, including `/anthropic/../api/users` and its encoded forms, get 404;
  - a streamed answer arrives piece by piece, not all at the end, and closing the client ends the upstream request;
  - a gateway status and body, such as a guardrail's 400, pass through unchanged;
  - `/anthropic/` requests carry `x-bf-mcp-include-clients: none`, `/mcp` requests don't;
  - gateway down for 2 seconds: the request waits and succeeds;
  - gateway down for longer than `connect_wait`: status 400 with an Anthropic-style error body whose message is `Can't reach the gateway at <host:port>. Check your connection, or ask your administrator whether it is running.`;
  - 502, 503 and 504 from a proxy in front of the gateway pass through unchanged, because they may be worth a retry;
  - the gateway key isn't in anything logged, at any level.
- [ ] **Step 2:** Implement `connector/server.py`.
- [ ] **Step 3:** Use it in `run_turn`. Add `test_agent_never_holds_the_key`: with the shell rule removed, a shell command run by the agent prints its environment, and neither that nor the environment or arguments of any process in the turn's tree contains the key. (`runner.py` itself holds it, outside the tree.)
- [ ] **Step 4:** Change `test_gateway_offline` from an expected failure to a normal test: non-zero exit in under 60 seconds, and the output contains `Can't reach the gateway`. Remove `GATEWAY_KEY` from the turn's environment.
- [ ] **Step 5:** Update `docs/trial-result.md`. Run everything, with the real gateway too. Commit.

### Task 2: Keep and renew the key

**Files:**
- Create: `connector/keys.py`, `connector/tests/test_keys.py`
- Modify: `requirements.txt` (`keyring`, pinned), `trial/tests/test_real_gateway.py`, `docs/trial-result.md`

**Interfaces:**
- Consumes: `KeySource`, `KeyUnavailable`.
- Produces: `StoredKey(gateway_url: str, identity_token: Callable[[], Awaitable[str]], *, name: str, kind: str = "gateway", store: KeyStore = SystemKeyStore(), clock: Callable[[], datetime] = ...)`, which implements `KeySource`, and has `async def sign_out(self) -> str | None`, which returns a warning to show, if any. `identity_token` returns the person's current Keycloak access token, or raises `SignInNeeded`. The app's sign-in supplies it.
- Produces: `KeyStore`, a protocol with `load(gateway_url) -> dict | None`, `save(gateway_url, record)` and `delete(gateway_url)`. The record holds `id`, `value` and `expires_at`. `SystemKeyStore` uses `keyring` and refuses backends that store in plain text.

- [ ] **Step 1:** Write failing tests with an in-memory store, a fake clock and a fake gateway that follows the routes:
  - no stored key: one is created with `POST`, stored, and used;
  - more than 24 hours left: no request is made;
  - 24 hours or less left: it is renewed first; if that renewal fails and the key hasn't expired, the old one is still used, and renewal isn't tried again for 5 minutes;
  - the gateway answers a model or MCP request with 401: one renewal, one repeat of the request, and never a second repeat. The repeat is safe because a 401 means nothing ran;
  - ten requests at once with an expired key: exactly one renewal;
  - renewal says `key_not_found`: a new key is created;
  - `key_disabled`, `no_access_profile`, `no_role`, `signin_refused`, `too_many_keys` and `SignInNeeded` each give their own plain message that tells the person what to do, with no retry loop;
  - another connector on the same computer renewed the key first: the stored value is read again before renewing;
  - renewal succeeds but saving fails: the new value is still used, and the person is warned once, without the value.
  - the client disconnects while a renewal runs: the renewal finishes and is stored, because the old key is already dead;
  - `KeyUnavailable` reaches the person: the connector answers 400 with its message, in the same body as the offline error;
  - `sign_out()` deletes the key at the gateway, then from the store. If the gateway can't be reached, the local copy is still deleted and the result says that the key may work until its `expires_at`;
  - `Connector(..., port: int = 0, token: str | None = None)` can be started again at the same address with the same token. A given token of fewer than 32 characters is refused.
- [ ] **Step 2:** Implement. The renewal request goes to the gateway only, with the identity token only.
- [ ] **Step 3:** Add a real-gateway test: create a key through `StoredKey`, make the key expired or dead (for example by renewing it elsewhere), and run a turn that succeeds.
- [ ] **Step 4:** Test `SystemKeyStore` for real on Windows and macOS in the workflow, under a test name that it deletes afterwards. On Linux without a credential service, it must say so clearly.
- [ ] **Step 5:** Commit.

### Task 3: Recover after a blocked prompt

**Files:**
- Create: `trial/agent/.pi/extensions/` with one extension
- Modify: `trial/mock_gateway.py` (refuse any request whose conversation holds the blocked text, as the real gateway does), `docs/trial-result.md`
- Test: `trial/tests/test_blocked_prompt.py`

- [ ] **Step 1:** Write failing tests that hold one conversation over several prompts. `run_turn` runs one prompt with `--no-session`; find the smallest way to send several (Omnigent's session commands, or Pi's RPC mode with the same extension) and say which:
  - blocked prompt, then `hello`: the second succeeds, the blocked text isn't in its request, and earlier messages still are;
  - a tool result with the blocked text: the following prompt succeeds;
  - the person sees the gateway's reason plus one line saying that the message was left out and they can go on;
  - an error that isn't a guardrail block leaves the conversation as it was;
  - Omnigent restarts Pi in the middle of the session: the blocked text doesn't come back;
  - the same through the real gateway with `SECRET-123`.
- [ ] **Step 2:** Implement with Pi's `context` event. Replace the text of what was added since the last good answer with `[Left out: the gateway blocked this message.]`, keeping the message order valid for the provider (every tool call keeps a result).
- [ ] **Step 3:** If an answer rule blocks the model's answer, the prompt itself was fine. Say what happens then, and test it.
- [ ] **Step 4:** Commit.

### Task 4: Put it in the hand test and run it everywhere

**Files:**
- Modify: `trial/by_hand.py`, `docs/windows-checklist.md`, `README.md`, `docs/trial-result.md`

- [ ] **Step 1:** `by_hand pi` uses the connector, so Pi never sees the pasted key. Update the checklist: step 2.5 no longer needs `/new`, and a new step stops the gateway and expects the clear error.
- [ ] **Step 2 (controller):** Run on Windows and macOS. Fix what fails.
- [ ] **Step 3:** Update the results table and the "To handle before a product uses this" list.
