# Trial result

**Outcome: Provisional** (24 December 2026). Nothing has run on Windows or macOS yet. The
evidence so far supports no choice between the plan's three outcomes ("Go", "Go, with
Pi in WSL on Windows", "Stop and rethink") until the Windows run.

GitHub cost so far: $0. The workflow has not been run.

| Check | Linux | Windows | macOS |
|---|---|---|---|
| Chat through the gateway with the person's key | Passed | Not run yet | Not run yet |
| Gateway MCP tool call | Passed | Not run yet | Not run yet |
| Editing a file | Passed | Not run yet | Not run yet |
| The shell rule blocks a command | Passed | Not run yet | Not run yet |
| A refused prompt shows the gateway's message | Passed | Not run yet | Not run yet |
| Home folder with a space and an accent | Passed | Not run yet | Not run yet |
| A refused key isn't replaced by another one | Passed | Not run yet | Not run yet |
| A failing MCP tool leaves the session usable | Passed | Not run yet | Not run yet |
| Offline gateway: clear error within 60 seconds | **Fails**, known problem below | Not run yet | Not run yet |
| Pi starts without Git Bash | Windows only | Not run yet | Windows only |
| Pi's launcher passes arguments unchanged | Passed | Not run yet | Not run yet |
| The session ID is on every request | Passed | Not run yet | Not run yet |
| An overdue turn leaves no process behind | Passed | Not run yet | Not run yet |
| Real gateway: log, session, guardrail, MCP tools, subscription key | Passed | Not run yet | Not run yet |
| Checklist: Claude Code with a real subscription, in WSL | Not applicable | Not run yet | Not applicable |
| Checklist: 30 minutes of real work with Pi | Not applicable | Not run yet | Not applicable |

"Passed" on Linux is an automated test with a scripted model, not a real one.

What remains untested:

- Everything on Windows and macOS. What this page says about Windows comes from reading the source.
- Pi with a real model, and Claude Code with a real subscription.
- The real gateway with Pi on Windows or macOS. The GitHub workflow has no gateway program
  and skips those tests. The checklist covers it on Windows; nothing covers it on macOS.
- That requests go to the gateway "and nowhere else". No test proves this. See the
  downloads under "Omnigent connects to other addresses" below.

## Known limits

- A sub-agent gets its own session ID, so the gateway shows its requests as a separate session.
- With more than 8 active sessions on one runner, Omnigent closes and reopens connections to
  MCP servers more often.
- After a refused prompt, every later prompt is refused until `/new`. Details are below.

## Problems found

Problems found with Omnigent 0.27.0, Pi 1.11.0 and the gateway. Each one says how it is
tested, if at all. A test marked `xfail(strict=True)` fails the run once its problem is
gone.

## An offline gateway takes over 3 minutes and gives no clear error

Test: `trial/tests/test_failures.py::test_gateway_offline`. Seen on Linux.

Expected: with nothing listening at the gateway address, the turn ends with a
clear error within 60 seconds.

What happens: the turn ends after about 195 seconds with exit code 1. The output
is an Omnigent crash report saying "Turn did not complete within 120s ...
subscribe-after-post race". It never mentions the gateway or the refused
connection; `connect ECONNREFUSED` appears only in Omnigent's runner log.

Why:

- Pi retries 7 times, waiting 2, 4, 8, 16, 32, 60 and 60 seconds. Omnigent
  writes this budget over the person's own Pi settings
  (`omnigent/inner/pi_executor.py`, `_build_env_and_dir`).
- The agent's `llm.retry` setting can't shorten it: Omnigent passes that to some
  agents but not to Pi (`omnigent/runtime/workflow.py`, `_build_pi_spawn_env`).
  Tried with `max_retries: 1`; the turn still took 196 seconds.
- A headless run replaces the real error with a generic "did not complete within
  120s" message (`omnigent/chat.py`, `_run_bound_turn`).

## Windows: npm's `pi.cmd` would lose most of Omnigent's command line

This comes from reading the source. It has not been confirmed on Windows.

npm installs Pi on Windows as `pi.cmd`, which runs through `cmd.exe`, and
`cmd.exe` stops reading the command line at the first newline. Omnigent passes
its system prompt, which has several lines, as an argument
(`omnigent/inner/pi_executor.py`, `_PiRpcSession.start`). Everything after the
first newline would be lost: the gateway tools, the limits on Pi's own tools,
and the hook that enforces the shell rule.

Unlike the problem above, this one has a fix here and no `xfail`: the runner
starts Pi through `gateway-pi` (`pi_launcher/`), which runs Pi with `node` and
no shell. `trial/tests/test_pi_launcher.py` checks that arguments arrive
unchanged.

## Windows: without Git Bash, Pi couldn't read its gateway key

From source, not confirmed on Windows.

Omnigent wrote Pi's key setting as a shell command, `!node '<path>'`
(`omnigent/inner/pi_executor.py`, `_build_env_and_dir`), which Pi runs for each request:

- Without any bash, Pi uses `cmd.exe`, which takes the single quotes as part of the path
  (`pi-coding-agent/dist/core/resolve-config-value.js`).
- With WSL installed, Pi finds `System32\bash.exe` and runs the command inside Linux, where
  the path doesn't exist. It then never tries `cmd.exe` (`dist/utils/shell.js`, `getShellConfig`).

This one has a fix here: with `patches/0003-pi-static-key.patch`, Pi reads a fixed key from its own
environment (`OMNIGENT_PI_GATEWAY_KEY`), without a shell, on every system. The key isn't written
to a file or put on a command line. Our provider's key is fixed. A key from an `auth_command`,
which Omnigent refreshes, still uses the shell command and still has this problem.

Tests: `trial/tests/test_pi_key.py`; on Windows also
`trial/tests/test_failures.py::test_without_sh_on_path`, which has not run yet. In a turn watched
by hand on Linux, Pi started no shell command at all.

## The gateway offers the model each MCP tool a second time, under a name Pi can't run

Seen on Linux with the real gateway (built from `claude/gateway-fork`).

Expected: the model gets the person's allowed MCP tools once, from Pi.

What happens: by default the gateway also adds those tools itself to every model
request. The model sees `gateway__tools-echo`, which Pi offers, and
`tools-echo`, which the gateway added. When the model picks the second one, Pi
answers "Tool tools-echo not found" and the call is wasted. The model also reads
every tool's description twice.

Why: the gateway leaves out tools that the client already offers, but only
recognises the naming of Claude Code, Gemini CLI, Qwen Code, Codex and OpenCode
(`core/mcp/toolmanager.go`, `buildIntegrationDuplicateCheckMap`).

This one has a fix here: Pi sends `x-bf-mcp-include-clients: none` with its model
requests, and the gateway then adds no tools. The header is set in the provider
config (`trial/runner.py`, `write_provider_config`), and
`patches/0002-pi-gateway-headers.patch` makes Omnigent pass configured headers on
to Pi. It must not be sent to `/mcp`, where it empties the tool list.

Tests: `trial/tests/test_real_gateway.py::test_each_mcp_tool_offered_once` and, for
`/mcp`, `trial/tests/test_pi_gateway.py::test_only_model_requests_turn_off_the_gateways_own_tools`.

The gateway's setting `mcp_disable_auto_tool_inject` also turns this off, for
everyone. The trial keeps the gateway's default.

## The gateway's log keeps the text of a blocked prompt

This is by design, not a fault. A prompt that a rule blocks never reaches the
provider, but the gateway logs it as it was sent, so an admin who reads the log can
read the secret in it. According to the gateway's developers, a guardrail profile
that redacts instead of blocking keeps the secret out of the log. They checked that;
this trial didn't.

## After a refused prompt, every later prompt in the same Pi conversation is refused

Seen on Linux by hand with the real gateway. It has no test.

Expected: the gateway refuses the prompt that breaks a rule, and the next prompt works.

What happens: the refused prompt stays in the conversation. Pi sends the whole
conversation each time, so the gateway finds the same text again and refuses
"hello" as well. `/new` starts a conversation that works.

## Omnigent connects to other addresses

Neither connection is a model or MCP request. No test proves that there are no others.

### A model catalogue from github.com/mlflow: turned off

Omnigent downloads a list of models from `github.com/mlflow`
(`omnigent/onboarding/providers/__init__.py`, `_MLFLOW_CATALOG_URL`). The runner now sets
`OMNIGENT_DISABLE_CATALOG_LOOKUP=1`. Checked by hand on Linux with a proxy that logs and refuses
every connection: turns tried `github.com` once or twice without the setting, and never with it.
Turns work with it. The proxy sees only programs that use the proxy settings, so this doesn't
rule out other connections.

### A word list from openaipublic.blob.core.windows.net: breaks the chat screen when blocked

Seen on Linux by hand, on a computer that blocks this address. It has no test.

After a refused prompt, the chat screen counts tokens itself
(`omnigent/repl/_repl.py`, `_update_context_ring_estimate`). The library it uses,
`tiktoken`, first downloads a word list from that address. If it can't, a Python error
fills the screen with "Press ENTER to continue...". The conversation goes on after that.
