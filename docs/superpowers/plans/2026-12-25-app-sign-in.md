# App: Whole Chain and Single Sign-in Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two people sign in once each with Keycloak and chat with Pi through a shared central server, and everything they do reaches the gateway under their own name.

**Architecture:** A central Omnigent server holds chats and offers one agent, ours. Each computer runs a connector (holds the gateway key) and `omnigent host` (runs Pi). The desktop app makes three sign-ins in one browser tab: Keycloak for the gateway, then the central server twice, for the window and for the host.

**Tech Stack:** Python 3.12, pytest, Omnigent 0.27.0 server and Electron shell (JavaScript, `node --test`), Keycloak 26.5, the gateway from `claude/gateway-fork`.

**Spec:** steps 1 and 2 of "Branded client app with sign-in: plan", approved by the owner on 2026-12-25 (https://claude.ai/artifact/NfbGuVqTWfAgNAZUm3gtBa), under the design at https://claude.ai/artifact/SqgYzDCBPf5S4tfzSRd1op.

## Global Constraints

- Omnigent is pinned to 0.27.0 and Pi to 1.11.0. Shell patches are made for the `v0.27.0` tag, and the build fails if one doesn't fit exactly.
- No token or key in a log, an argument list or an agent's environment. Only the connector's local token reaches an agent.
- The repository is public: no real address, name or secret. Test people are `alice@trial.test` and `bob@trial.test`.
- The gateway's code isn't changed.
- Sign-in uses the system browser, `http://127.0.0.1:<free port>/callback`, PKCE S256 and a random `state`.

## Review Focus

1. The person signs in to Keycloak as somebody else for the second or third sign-in: the app refuses, and revokes all three.
2. The person closes the browser tab halfway: nothing is left half signed in, and **Sign in** works again.
3. The computer sleeps past the access token's life: the next request renews it without a browser.
4. Keycloak replaces the offline token at each use, and two parts of the app ask at the same moment: one refresh happens.
5. The app is killed: the connector ends by itself.

### Task 1: The whole chain with two people

**Files:**
- Create: `server/config.yaml`, `server/agent/gateway-pi/config.yaml`, `server/agent/gateway-pi/tools/mcp/gateway.yaml`
- Create: `chain/keycloak.py`, `chain/central.py`, `chain/person.py`, `chain/tests/conftest.py`, `chain/tests/test_chain.py`
- Modify: `trial/real_gateway.py` (accept another identity provider and several people)

**Interfaces:**
- `Keycloak(home: Path, data: Path)`, a context manager with `issuer: str`. It imports a realm with clients `central-server` (confidential) and `gateway-desktop` (public, PKCE S256, redirect `http://127.0.0.1/*`, audience mapper for `gateway`, `offline_access` optional), and both people. `KEYCLOAK_HOME` names its folder; without it the tests are skipped.
- `CentralServer(data: Path, keycloak: Keycloak)`, a context manager with `url: str`.
- `Browser()`, one person's browser: `sign_in(url: str) -> str` follows redirects, fills Keycloak's form when shown, and returns the final loopback URL. `forms_filled: int`.
- `Person(email, home, central, gateway, keycloak)`, a context manager that signs in, then runs a `Connector` with `StoredKey` and `omnigent host`. `chat(prompt: str) -> str` returns the text of the finished answer; `client: httpx.Client` is signed in to the central server.

- [ ] **Step 1:** Write failing tests:
  - `test_one_password_gives_three_sign_ins`: `forms_filled == 1` after all three;
  - `test_requests_are_logged_under_each_person`: each person chats with `USE_ECHO`; in the gateway's log every entry with one session's ID has that person's user, and there is at least one model and one MCP entry each;
  - `test_nobody_opens_another_persons_chat`: Bob's `GET /v1/sessions/{alice's}` and `/items` answer 403 or 404, and Alice's session isn't in his list; he can't start a session on her host;
  - `test_only_our_agent_is_offered`: `GET /v1/agents` lists `gateway-pi` alone;
  - `test_shell_and_file_changes_ask_first`: `USE_SHELL` and `USE_EDIT` wait for an answer. Approving runs them, refusing doesn't;
  - `test_file_changes_outside_the_project_are_blocked`: a write to a file beside the project folder is refused, even after the person approves it (Omnigent asks first; the file tools on the person's computer then refuse);
  - `test_other_tools_are_blocked`: tools that would go around the question, such as `sys_watch_set`, are refused;
  - `test_blocked_prompt_shows_the_gateways_reason`;
  - `test_server_never_sees_a_persons_values`: the connector's token and the gateway key are in no file under the server's data folder, nor in its log.
- [ ] **Step 2:** Write the settings and helpers until they pass. The server gets placeholder values for `GATEWAY_URL` and `GATEWAY_TOKEN`.
- [ ] **Step 3:** Record what was found in `docs/chain-result.md`. Commit.

### Task 2: The connector as a program

**Files:**
- Create: `connector/__main__.py`, `connector/tests/test_main.py`

**Interfaces:**
- `python -m connector`, JSON objects, one per line.
  - In first: `{"gateway_url", "person", "name", "port"?, "token"?}`; `person` is the token's issuer and subject. Out: `{"event": "ready", "url", "token"}` or `{"event": "failed", "message"}`.
  - Out: `{"event": "identity_token", "id": n}`. In: `{"id": n, "token": "..."}` or `{"id": n, "sign_in_needed": true}`, or only `{"id": n}` when Keycloak can't be reached.
  - In: `{"command": "check"}`, which makes sure there is a key. Out: `{"event": "checked", "message": null | str}`.
  - In: `{"command": "sign_out"}`. Out: `{"event": "signed_out", "warning": null | str}`, then exit 0.
- Logs go to standard error only.

- [ ] **Step 1:** Write failing tests that start the program: ready and a forwarded request; the token question reaches the parent and its answer is used; `check` with `no_access_profile` gives that message; sign-out deletes the key at the gateway; it exits within 5 seconds when standard input closes; restart with the same port and token; no secret on standard error. Tests choose an in-memory store through a small test program that calls `main(store=...)`.
- [ ] **Step 2:** Implement `main(store: KeyStore = SystemKeyStore()) -> int`. Commit.

### Task 3: The joined sign-in in the shell

**Files:**
- Create: `desktop/build.py` (gets Omnigent's `v0.27.0`, applies `desktop/patches/`, copies `desktop/src/`), `desktop/src/joined_sign_in.js`, `desktop/src/keycloak.js`, `desktop/src/host_sign_in.js`, `desktop/test/*.test.js`

**Interfaces:**
- No patch for the chain: `joined_sign_in.js` has its own local listener for all the steps. That is less to keep up with each Omnigent release than a change to `runLoopbackAuthorization`.
- `keycloak.js`: `createKeycloak({issuer, clientId, store, fetch})` with `authorizeUrl`, `exchange`, `accessToken(): Promise<string>` (throws `code: "sign_in_needed"`), `signOut()`. One refresh at a time; a replaced offline token is saved before the access token is returned.
- `joined_sign_in.js`: `signIn({serverUrl, keycloak, openExternal, signal, differentAccount})` resolves `{email, window: {token, refreshToken}, host: {token, refreshToken, expiresAt}}`, or throws with `code` in `different_people`, `canceled`, `timed_out`, `refused`, `network`. It opens the browser once.
- The order is central server for the window, central server for the host, Keycloak last. Keycloak ends the browser's session after a sign-in for offline access that started it (seen in Task 1), so Keycloak first means a second password.
- `writeHostSignIn(serverUrl, host)` writes `auth_tokens.json` in the app's own `OMNIGENT_DATA_DIR` as `store_token` in `omnigent/cli_auth.py` does, keeping other servers' entries and using mode 0600.

- [ ] **Step 1:** Write failing tests with a fake Keycloak and server: the browser is opened once; the five Review Focus cases that belong here; an offline token renews after a restart; a different account first ends the browser's session (`prompt=login` only takes the same person's password, seen with the real Keycloak); Omnigent's own `load_token` in Python reads what `writeHostSignIn` wrote.
- [ ] **Step 2:** Implement. Run the same code against the real Keycloak and central server of Task 1, with `Browser` as the browser. Commit.

### Task 4: Screens and errors

**Files:**
- Create: `desktop/src/app_session.js`, `desktop/screens/sign-in.html`, `desktop/patches/0002-use-our-session.patch`, tests

**Interfaces:**
- `createAppSession({...})` owns the order: sign in, connector, `check`, host, window. States: `signed_out`, `signing_in`, `no_access`, `starting`, `ready`, `sign_in_again`, `server_offline`, each with `message` and `actions`.

- [ ] **Step 1:** Write one failing test for each row of the approved error table: no role, no profile, sign-in ended (chat stays open), gateway offline, central server offline (keeps trying), wrong account.
- [ ] **Step 2:** Implement, connect it to the shell, and run the shell on Linux under a virtual screen: sign in, chat, quit, start again without a browser, sign out. Keep a screenshot of each state for review. Commit.
