# Windows Trial Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A repeatable test that shows Pi and Claude Code working through the gateway on Windows and Mac, and a go or no-go decision.

**Architecture:** Stock Omnigent starts Pi, which talks to a stand-in gateway in automated tests and to the real gateway in an integration test. The same tests run on Linux, Windows and Mac. A person then repeats the main checks on a real Windows 11 computer.

**Tech Stack:** Python 3.12, pytest, Omnigent 0.27.0 (PyPI), Pi 1.11.0 (npm `@earendil-works/pi-coding-agent`), Node 22.19 or later, GitHub Actions.

**Spec:** https://claude.ai/artifact/SqgYzDCBPf5S4tfzSRd1op (approved 2026-12-24)

## Global Constraints

- Omnigent is pinned to 0.27.0 and Pi to 1.11.0.
- `DO_NOT_TRACK=1` is set for every Omnigent run.
- No provider key or gateway key is committed. Tests use the fake key `sk-bf-test`.
- Every model and MCP request goes to the gateway address, and nowhere else.
- The gateway's code isn't changed by this plan.
- GitHub Actions: changed on 2026-12-25, when the client moved to a branch of the public gateway repository, where standard runners are free. Runs start only by pushing to `claude/client-run/windows` or `claude/client-run/macos`, never on ordinary pushes or a schedule. Everything is proven on Linux locally first.

## Review Focus

1. A user folder with a space or accented letter in its name: Pi still starts.
2. A Windows computer without Git Bash: Pi can still read its gateway key.
3. The gateway is offline: the turn ends with a clear error within 60 seconds.
4. The person's key is refused: the turn ends with the gateway's message, and Pi doesn't fall back to another key on the computer.
5. A tool fails on the gateway: the agent sees the error, and the session stays usable.

### Task 1: Repeat the Linux result as automated tests

**Files:**
- Create: `requirements.txt` (pinned `omnigent==0.27.0` and pytest), `package.json` + lock file (pinned Pi)
- Create: `trial/__init__.py`, `trial/mock_gateway.py`, `trial/runner.py`
- Create: `trial/agent/config.yaml`, `trial/agent/tools/mcp/gateway.yaml`
- Test: `trial/tests/test_pi_gateway.py`, fixtures in `trial/tests/conftest.py`

**Interfaces:**
- Produces: `MockGateway(port: int = 0)`, a context manager with `url: str` (no trailing slash, `http://127.0.0.1:<port>`) and `requests: list[Request]`. `Request` is a dataclass with `method: str`, `path: str`, `headers: dict[str, str]` (lower-case names) and `body: dict`.
- Produces: `run_turn(prompt: str, *, gateway_url: str, key: str, home: Path, env: dict[str, str] | None = None, timeout: float = 60) -> TurnResult`. `TurnResult` is a dataclass with `exit_code: int`, `output: str` (stdout and stderr) and `seconds: float`. `env` entries are applied last, so a test can add variables. A turn over `timeout` is killed with its whole process tree and raises `subprocess.TimeoutExpired`.

A working spike to start from is in `/home/user/spike/t` (`mock.py`, `home/config.yaml`, `agent/`), with Omnigent in `/home/user/spike/v` and Pi in `/home/user/spike/npm`.

- [ ] **Step 1:** Port the spike's agent folder and provider config. The gateway address is `${GATEWAY_URL}` in the MCP file; `runner.py` writes `config.yaml` under `home` with the real address, as Omnigent doesn't expand variables in `base_url`. The provider key is `api_key_ref: env:GATEWAY_KEY`.
- [ ] **Step 2:** Write the failing tests:
  - `test_model_request_uses_person_key`: prompt `hello`, exit code 0; at least one `POST` to a path starting `/anthropic/v1/messages`, and every such request has `authorization == "Bearer sk-bf-test"`.
  - `test_mcp_tool_call`: prompt `USE_ECHO` causes exactly one `/mcp` request with body `method == "tools/call"`, carrying the same `authorization`, and output contains `ECHO-OK`.
  - `test_shell_rule_blocks`: prompt `USE_SHELL` makes the stand-in ask for a shell command that creates a marker file in a test-chosen folder. Output contains `SHELL-BLOCKED` and the marker file doesn't exist. A companion test, `test_shell_runs_without_rule`, runs the same prompt with the rule removed from a copy of the agent and asserts that the marker file does exist, so the first test can't pass by accident.
  - `test_guardrail_refusal`: prompt `BLOCKME` gives a non-zero exit code and output containing `blocked by profile test`.
- [ ] **Step 3:** Run them and check they fail because `runner.py` doesn't exist.
- [ ] **Step 4:** Implement `runner.py`: `omnigent run <agent> --no-session -p <prompt>`, a fresh `OMNIGENT_CONFIG_HOME` and `OMNIGENT_DATA_DIR` under `home`, `HOME` and `USERPROFILE` set to `home`, and no inherited `ANTHROPIC_*` or `OPENAI_*` variables. It must be written to work on Windows and macOS too: no shell, no POSIX-only calls without a Windows branch, UTF-8 decoding with replacement.
- [ ] **Step 5:** Run `pytest trial/tests/test_pi_gateway.py -v`. Expected: 5 passed.
- [ ] **Step 6:** Commit.

### Task 2: Cover the likely failures

**Files:**
- Modify: `trial/mock_gateway.py`, `trial/runner.py` as needed
- Test: `trial/tests/test_failures.py`
- Create if needed: `docs/trial-result.md`

**Interfaces:**
- Consumes: `MockGateway` and `run_turn` from Task 1.
- Produces: `MockGateway(port=0, refuse_key: bool = False, tool_error: bool = False)`.

- [ ] **Step 1:** Write the tests:
  - `test_home_with_space_and_accent`: `home` is a folder named `Zoë Test`; prompt `hello` exits 0.
  - `test_gateway_offline`: nothing listens on the port; exit code is non-zero in under 60 seconds, and the output isn't empty.
  - `test_refused_key_has_no_fallback`: `refuse_key=True` returns 401 with message `key refused by gateway`, while `ANTHROPIC_API_KEY=sk-other` is set through `env`. Exit code is non-zero, output contains `key refused by gateway`, and no recorded request contains `sk-other` in any header.
  - `test_mcp_error_keeps_session`: `tool_error=True` returns an MCP result with `isError: true` and text `ECHO-FAILED`; prompt `USE_ECHO` exits 0, and the next model request contains `ECHO-FAILED`.
  - `test_without_sh_on_path` (skipped except on Windows): `PATH` has no folder holding `sh.exe` or `bash.exe`; prompt `hello` exits 0.
- [ ] **Step 2:** Run them and record which fail.
- [ ] **Step 3:** Fix problems in our own files. Record a problem inside Omnigent or Pi in `docs/trial-result.md`, and mark that test `xfail(strict=True)` with the reason.
- [ ] **Step 4:** Run `pytest trial -v`. Expected: all pass, skip or are a recorded xfail.
- [ ] **Step 5:** Commit.

### Task 3: Run on Windows and Mac

**Files:**
- Create: `.github/workflows/trial.yml`
- Create: `pi_launcher/` (a small installable Python package)
- Modify: `trial/runner.py`, `requirements.txt`, `trial/tests/test_failures.py`, `docs/trial-result.md`
- Test: `trial/tests/test_pi_launcher.py`

**Why a launcher:** On Windows, npm installs Pi as `pi.cmd`, which runs through `cmd.exe`. That stops reading the command line at the first newline, and Omnigent's system prompt has several. Everything after it is lost: the gateway tools, the limits on Pi's own tools, and the hook that enforces the shell rule. Found by reading the source, and to be confirmed on the first Windows run.

**Interfaces:**
- Consumes: `run_turn` from Task 1.
- Produces: a console script `gateway-pi`, which pip installs as a real `.exe` on Windows. It runs `node <Pi's cli.js> <args unchanged>` without a shell, passes stdin, stdout and stderr through untouched, and exits with Pi's exit code. It reads the location of Pi's JavaScript entry file from `GATEWAY_PI_ENTRY`, and finds `node` on `PATH`.

- [ ] **Step 1:** (Superseded by the Global Constraints: see `trial.yml`.) Write the workflow: `workflow_dispatch` only, with a required choice input `system` of `windows-2025` or `macos-15` that runs one job, `timeout-minutes: 12`, `permissions: contents: read`, actions pinned by commit SHA, and pip and npm caches. It installs the pinned versions, runs `pytest trial -v`, and uploads nothing.
- [ ] **Step 2:** Check it with `actionlint`. Expected: no output. Commit the workflow by itself.
- [ ] **Step 3:** Write `test_launcher_passes_arguments_unchanged`: with `GATEWAY_PI_ENTRY` pointing at a small test script that prints its arguments and stdin as JSON and exits with 7, and stored in a folder named `Zoë Test`, call `gateway-pi` with the arguments `first\n\nsecond line`, `quote"inside`, `100%PATH%`, an empty string and `Zoë`, and UTF-8 text on stdin. Every argument and stdin arrive unchanged, and the exit code is 7. Run it and check it fails.
- [ ] **Step 4:** Write the launcher, install it through `requirements.txt`, and make `runner.py` set `OMNIGENT_PI_PATH` to it and `GATEWAY_PI_ENTRY` to Pi's entry file on every system. If Omnigent filters `GATEWAY_PI_ENTRY` out of Pi's environment, choose the simplest mechanism that survives and say which.
- [ ] **Step 5:** Add the finding to `docs/trial-result.md`, stating that it comes from the source and hasn't been confirmed on Windows.
- [ ] **Step 6:** Run `pytest trial -v`. Expected: all pass, skip or are a recorded xfail. Commit.
- [ ] **Step 7 (controller):** Once the repository exists, run Windows on the workflow commit, to confirm or refute the finding, and then on the launcher commit. Fix failures by reading the log first, so that each paid run tests a specific change. When Windows passes, run it once more to check it is repeatable, then run macOS once. Keep a tally of minutes and cost in `docs/trial-result.md`.

### Task 4: Send a session ID from Pi

**Files:**
- Create: `patches/0001-pi-session-id.patch`, `scripts/install_omnigent.py`
- Modify: `requirements.txt`, `.github/workflows/trial.yml`
- Test: `trial/tests/test_session_id.py`

**Interfaces:**
- Consumes: `MockGateway` and `run_turn` from Task 1.
- Produces: `scripts/install_omnigent.py`, which installs `omnigent==0.27.0` and applies every patch in `patches/` to the installed package, on all three systems, and fails if a patch doesn't apply cleanly.

- [ ] **Step 1:** Write `test_session_id_on_every_request`: a turn with `USE_ECHO` makes at least two model requests and one MCP `tools/call`, all with the same non-empty `x-bf-session-id` of at most 255 characters; a second `run_turn` has a different one. The MCP setup requests (`initialize`, `tools/list`) carry it too if the connection belongs to one session; if Omnigent shares a connection between sessions, the ID must be per call and never another session's. Run it and check it fails.
- [ ] **Step 2:** Change the provider settings that `omnigent/inner/pi_executor.py` writes for Pi so that a non-Databricks gateway provider's `headers` include `x-bf-session-id` set to the Omnigent session's ID. Databricks routes keep their current headers. Do the same for the MCP connection, only when its server is configured to receive it: a header value of `${OMNIGENT_SESSION_ID}` in `tools/mcp/gateway.yaml` is replaced with the session's ID. No other MCP server receives the ID.
- [ ] **Step 3:** Save it as a patch against the 0.27.0 wheel's files, and write the install script.
- [ ] **Step 4:** In a fresh virtual environment, run the script and then `pytest trial -v`. Expected: all pass, skip or are a recorded xfail.
- [ ] **Step 5:** Commit.

The header name and its use on both paths come from the gateway's agreed routes, `client-routes-v1.md` in the project's files: one random ID per app session, at most 255 characters.

### Task 5: Test against the real gateway

**Files:**
- Create: `trial/real_gateway.py`
- Test: `trial/tests/test_real_gateway.py`

**Interfaces:**
- Consumes: `MockGateway` (as the gateway's model provider and MCP server) and `run_turn`.
- Produces: `RealGateway(binary: Path, data: Path, upstream: MockGateway)`, a context manager with `url: str`, `key: str` and `log_entries() -> list[dict]`.

Build the gateway from `claude/gateway-fork` with `gateway/scripts/build.sh`, outside this repository.

- [ ] **Step 1:** Write the tests, skipped unless `GATEWAY_BIN` is set:
  - `test_request_logged_for_person`: the gateway's log entry for the turn names the test user.
  - `test_session_grouped`: the requests of one `USE_ECHO` turn share a session in the gateway's log, and it equals the `x-bf-session-id` that was sent.
  - `test_guardrail_blocks_pi`: a blocking regex rule for `SECRET-123` refuses the prompt, and the upstream receives no model request holding `SECRET-123`.
  - `test_only_allowed_mcp_tools`: a tool outside the person's access profile isn't offered to Pi, and one inside it is.
- [ ] **Step 2:** Start the gateway with a temporary data folder and a test admin, then create the user, access profile, key and rule through its API.
- [ ] **Step 3:** Run with `GATEWAY_BIN` set. Expected: 4 passed. A gateway fault is recorded in `docs/trial-result.md` and reported, not worked around.
- [ ] **Step 4:** Commit.

### Task 6: Write the checklist for a real Windows 11 computer

**Files:**
- Create: `docs/windows-checklist.md`

- [ ] **Step 1:** Write the checklist with exact commands and space to record each result. It takes about an hour and needs a gateway address the computer can reach and a Claude subscription.
  - **Pi directly on Windows:** a chat, a gateway MCP tool, editing a file, a blocked shell command, a refused prompt.
  - **Claude Code in WSL:** install Omnigent and Claude Code inside WSL, sign in through Anthropic's own screen, set the gateway address and send the gateway key in `x-bf-vk`. Check that the gateway logs the request against the person, the subscription pays rather than a gateway provider key, and a refused prompt never reaches Anthropic.
  - **Endurance:** use Pi for 30 minutes on a real task, and record crashes, hangs and leftover processes.
- [ ] **Step 2:** Run every command that also works on Linux, and mark the rest as untested in the document.
- [ ] **Step 3:** Commit.

### Task 7: Write up the result

**Files:**
- Modify: `docs/trial-result.md`

- [ ] **Step 1:** Record each check's result on each system, what remains untested, the GitHub cost, and one outcome:
  - **Go:** the automated checks pass on Windows and Mac, and the 30-minute session has no crash or hang.
  - **Go, with Pi in WSL on Windows:** Pi fails directly on Windows but works in WSL.
  - **Stop and rethink:** Pi is unreliable both ways.
  - Until the real-computer checklist is done, the outcome is **Provisional**, naming which of these the evidence points to.
- [ ] **Step 2:** Commit.
