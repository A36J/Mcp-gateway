# Trial result

**Outcome: Provisional, pointing to "Go"** (25 December 2026). The automated checks pass on
Linux, Windows and macOS, with Pi running directly on Windows. "Go" also needs the 30-minute
session on a real Windows computer, in `docs/windows-checklist.md`.

GitHub cost: $0. The runs use standard runners in a public repository, which are free.

| Run | System | Code | Result |
|---|---|---|---|
| [51731867666](https://github.com/A36J/mcp-gateway/actions/runs/51731867666) | Windows Server 2025 | Omnigent and Pi as published, 3 tests | 1 passed, 2 failed: the gateway tools were missing and **the shell rule wasn't enforced** |
| [51731919568](https://github.com/A36J/mcp-gateway/actions/runs/51731919568) | Windows Server 2025 | With our launcher and patches | 43 passed, 8 skipped, 1 known problem. Run twice with the same result |
| [51731871053](https://github.com/A36J/mcp-gateway/actions/runs/51731871053) | macOS 15 | With our launcher and patches | 44 passed, 7 skipped, 1 known problem |
| [51755521341](https://github.com/A36J/mcp-gateway/actions/runs/51755521341) | Windows Server 2025 | With the connector and the recovery after a blocked prompt, commit 3170b5b | 223 passed, 17 skipped |
| [51755520869](https://github.com/A36J/mcp-gateway/actions/runs/51755520869) | macOS 15 | The same | 224 passed, 16 skipped |
| [51758839713](https://github.com/A36J/mcp-gateway/actions/runs/51758839713) | Windows Server 2025 | Also with the recovery after a blocked answer, commit 22193db | 234 passed, 19 skipped |
| [51758839715](https://github.com/A36J/mcp-gateway/actions/runs/51758839715) | macOS 15 | The same | 235 passed, 18 skipped |
| [51768695376](https://github.com/A36J/mcp-gateway/actions/runs/51768695376) | Windows Server 2025 | Everything, commit 38b5540 | 263 passed, 24 skipped |
| [51768695254](https://github.com/A36J/mcp-gateway/actions/runs/51768695254) | macOS 15 | The same | 268 passed, 19 skipped |

The table below is about 38b5540. The real gateway was tested on Linux only, built from its commit ea99fa3.
On Windows and macOS a stand-in takes its place.

| Check | Linux | Windows | macOS |
|---|---|---|---|
| Chat through the gateway with the person's key | Passed | Passed | Passed |
| Gateway MCP tool call | Passed | Passed | Passed |
| Editing a file | Passed | Passed | Passed |
| The shell rule blocks a command | Passed | Passed | Passed |
| A refused prompt shows the gateway's message | Passed | Passed | Passed |
| The next prompt after a blocked one works, also after Pi restarts | Passed | Passed | Passed |
| Home folder with a space and an accent | Passed | Passed | Passed |
| A refused key isn't replaced by another one | Passed | Passed | Passed |
| A failing MCP tool leaves the session usable | Passed | Passed | Passed |
| Offline gateway: clear error within 60 seconds | Passed | Passed | Passed |
| The agent never holds the gateway key | Passed | Passed | Passed |
| A key that has died is renewed during a turn (real gateway) | Passed | Not run: no gateway program there | Not run: no gateway program there |
| The system's credential store keeps the key | Not run: this computer has none, and the error says so | Passed | Passed |
| Pi starts without Git Bash | Windows only | Passed | Windows only |
| Pi's launcher passes arguments unchanged | Passed | Passed | Passed |
| The session ID is on every request | Passed | Passed | Passed |
| An overdue turn leaves no process behind | Passed | Passed | Passed |
| Real gateway: log, session, guardrail, MCP tools, subscription key | Passed | Not run: no gateway program there | Not run: no gateway program there |
| Real gateway goes offline and comes back during a conversation | Passed | Not run: no gateway program there | Not run: no gateway program there |
| Hand-run Pi (`by_hand pi`) leaves nothing running, also when it is killed (with a stand-in for Omnigent on Windows and macOS) | Passed | Passed | Passed |
| Checklist: Claude Code with a real subscription, in WSL | Not applicable | Not run yet | Not applicable |
| Checklist: 30 minutes of real work with Pi | Not applicable | Not run yet | Not applicable |

"Passed" is an automated test with a scripted model, not a real one.

What remains untested:

- Omnigent's desktop and chat screens on Windows and macOS, and Windows 11 itself: the runner is Windows Server 2025.
- On Windows, stopping the hand-run gateway cleanly when its window closes, and closing Pi's window. Those tests
  need Linux or macOS. Another test kills the program that opened Pi, which is close to a closed window.
- Pi with a real model, and Claude Code with a real subscription.
- The real gateway with Pi on Windows or macOS. The GitHub workflow has no gateway program
  and skips those tests. The checklist covers it on Windows; nothing covers it on macOS.
- That requests go to the gateway "and nowhere else". No test proves this. See the
  downloads under "Omnigent connects to other addresses" below.

## Known limits

- A sub-agent gets its own session ID, so the gateway shows its requests as a separate session.
- With more than 8 active sessions on one runner, Omnigent closes and reopens connections to
  MCP servers more often.
- After a blocked prompt the conversation goes on, but not in every case. The cases where `/new`
  is still needed are below, under "After a refused prompt".
- A blocked prompt counts as answered: `omnigent run -p` ends with exit code 0, and only its
  output says that the prompt was blocked.

## To handle before a product uses this

- A conversation that is continued needs the connector at the address and with the token it had when the
  conversation started. Omnigent keeps both with the conversation. With new ones the chat works, but the gateway's tools are
  missing, and only a line in a log says so. `Connector` takes a fixed `port` and `token` for this;
  `by_hand` and the tests don't use them. Checked by hand on Linux, both ways.
- On Windows two Omnigent servers can listen on the same port, 6767, because Omnigent 0.27.0 binds it with `SO_REUSEADDR`
  (`omnigent/host/local_server.py`, `pick_local_port`). One session could then reach the other's server. The app needs its own port
  for each Omnigent server on Windows, or a patch that makes Omnigent use `SO_EXCLUSIVEADDRUSE`. `by_hand pi` only refuses to start
  while something answers on that port. From reading the source; not tried on Windows.
- Such a fixed token is a long-lived secret that Omnigent keeps on disk. While the app is closed, another account on the
  computer could listen on that port, and would get the token and the prompts. A product needs a random
  token for each installation and person, kept in the credential store and replaced at sign-out.
- `Connector` accepts a gateway address with plain `http`. If the gateway is on another computer, the key and the
  prompts then cross the network unencrypted. Whether to refuse that is still to be decided.
- With more than 8 active sessions, a tool that asks the person a question can lose its
  connection before they answer.
- The app must supply the person's sign-in (`identity_token` of `connector/keys.py`). Until
  then `by_hand` and most tests use a key that isn't renewed.
- The app must also give `StoredKey` a stable ID of the person (`person`, the token's issuer and
  subject). People who share a computer account then each have their own stored key.
- The connector doesn't support web proxies: it ignores proxy settings. A company whose gateway can only be
  reached through a proxy can't use it yet.
- The connector passes on only the request headers in its list (`FORWARDED` in `connector/server.py`). A gateway
  can be set up to read others, for example for webhooks or for MCP servers. Those are dropped until they are added there.
- When the gateway itself answers 429, 500, 502, 503 or 504, Pi tries again for minutes before the person sees an
  error. Measured on Linux with a stand-in: 8 requests in about 3 minutes for 429 and for 500; 503 and 504 hadn't ended when the
  turn was stopped after 280 seconds. 501 fails at once. Pi's code also repeats 520, 524 and 525.
- If the installation's ID can't be written to `~/.gateway-client/installation` and the credential store can't
  save the key either, each start adds a key at the gateway, until the person has the most keys allowed.
- The connector trusts the usual public certificates and those named by `SSL_CERT_FILE`, not
  the ones added to the computer's own store. The error says so if a gateway's isn't trusted.
- A program that runs as the same user can generally fetch the key from the computer's credential store,
  where `StoredKey` keeps it. That includes programs that the agent starts, although the agent isn't given the key.
  They can also use the gateway through the connector's token while the session runs. Closing that needs the agent to be isolated, in a
  sandbox or under a separate account.
- A Databricks address typed in as an ordinary gateway also gets the session header.

## Problems found

Problems found with Omnigent 0.27.0, Pi 1.11.0 and the gateway. Each one says how it is
tested, if at all.

## An offline gateway took over 3 minutes and gave no clear error

Seen on Linux, Windows and macOS. The fix passes on all three.

Expected: with nothing listening at the gateway address, the turn ends with a
clear error within 60 seconds.

What happened: the turn ended after about 195 seconds with an Omnigent crash report
that never mentioned the gateway.

Why:

- Pi retries 7 times, waiting 2, 4, 8, 16, 32, 60 and 60 seconds. Omnigent
  writes this budget over the person's own Pi settings
  (`omnigent/inner/pi_executor.py`, `_build_env_and_dir`).
- The agent's `llm.retry` setting can't shorten it: Omnigent passes that to some
  agents but not to Pi (`omnigent/runtime/workflow.py`, `_build_pi_spawn_env`).
- A headless run replaces the real error with a generic "did not complete within
  120s" message (`omnigent/chat.py`, `_run_bound_turn`).

This one has a fix here: the connector (`connector/server.py`), a small server on the
person's own computer between Omnigent and the gateway. It waits up to 10 seconds for a
gateway that can't be reached, then answers "Can't reach the gateway at ..." with status 400.
Pi decides by the text of an error whether to retry (`pi-ai/dist/utils/retry.js`): it retries
connection errors and most 5xx answers, but not this one. A turn now ends after about
22 seconds. If the gateway comes back while the connector waits, the turn goes on.

An address with port 429, 500, 502, 503, 504, 520, 524 or 525 would still be retried, because
Pi takes the number for a status.

Tests: `trial/tests/test_failures.py::test_gateway_offline` and `connector/tests/test_server.py`.

## The agent and its programs could read the gateway key

Omnigent and Pi had the key in their environment, and so did every program they started. Now
only the connector has it. Omnigent and Pi get the connector's address and a token that works
nowhere else. By default it is random and ends when the connector stops; a fixed one stays valid
(see "To handle before a product uses this"). `python -m trial.by_hand pi` does the same with the key
that the person pastes. That key stays in the environment of the window it was pasted in.

Test: `trial/tests/test_pi_gateway.py::test_agent_never_holds_the_key` looks for the key in what
a shell command of the agent prints, in the environment and arguments of every process of the
turn, and in every file the turn leaves.

## A gateway key stopped working after 7 days

A key lasts 7 days, and nothing renewed it. Now the connector can keep the key in the
computer's credential store and renew it (`connector/keys.py`, `StoredKey`):

- It renews the key in the last 24 hours, or when the gateway refuses it, and then repeats the
  refused request once. If the key can't be renewed, the person is told what to do. A gateway that
  refuses a new key too is asked for another one at most every 5 minutes.
- Signing out in one connector ends the key for the others on the same computer.
- A renewal ends the old key at once. So a renewal under way is finished even if the client
  leaves, and connectors on the same computer take turns, with a lock file in
  `~/.gateway-client`.
- If the credential store has lost the key, the connector finds it at the gateway by its name and
  renews it. The name ends with a random ID of this installation, kept in
  `~/.gateway-client/installation`, so that a person's other computers and computer accounts keep
  their own keys, even under the same name. A home folder that is copied to or shared with
  another computer takes the ID with it, and then the two can end each other's key.
- If the credential store takes longer than 10 seconds to save a new key, the requests go on. If
  it does so only after the person signed out in another connector, the deleted key's entry comes
  back, and the next renewal makes a new key as if nobody had signed out.
- A model provider can refuse the gateway's own key with 401 too, and the gateway passes that
  on. It then names the provider in `x-bifrost-routing-info-provider`, which it doesn't do when
  it refuses the person's key. The connector doesn't renew for those.
- Only Windows Credential Manager, the macOS Keychain, GNOME Keyring and KWallet are used.
  Without one of them there is an error that says so; the key is never put in a plain file.

Tests: `connector/tests/test_keys.py`, and with the real gateway
`trial/tests/test_real_gateway.py::test_dead_key_is_renewed_during_a_turn`.

## Windows: npm's `pi.cmd` loses most of Omnigent's command line

Found by reading the source and confirmed on Windows in run 51731867666. A chat worked, but the
model was offered no gateway tools, and a shell command that the rule forbids ran.

npm installs Pi on Windows as `pi.cmd`, which runs through `cmd.exe`, and
`cmd.exe` stops reading the command line at the first newline. Omnigent passes
its system prompt, which has several lines, as an argument
(`omnigent/inner/pi_executor.py`, `_PiRpcSession.start`). Everything after the
first newline is lost: the gateway tools, the limits on Pi's own tools,
and the hook that enforces the shell rule.

This one has a fix here: the runner
starts Pi through `gateway-pi` (`pi_launcher/`), which runs Pi with `node` and
no shell. `trial/tests/test_pi_launcher.py` checks that arguments arrive
unchanged.

## Windows: without Git Bash, Pi couldn't read its gateway key

From reading the source. The fix is confirmed on Windows; the fault itself was not run there.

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
`trial/tests/test_failures.py::test_without_sh_on_path`, which passes there. In a turn watched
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

This one has a fix here: the connector adds `x-bf-mcp-include-clients: none` to model
requests, and the gateway then adds no tools. It must not be sent to `/mcp`, where it
empties the tool list.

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

Seen on Linux by hand with the real gateway. The fix passes on Linux, Windows and macOS.

Expected: the gateway refuses the prompt that breaks a rule, and the next prompt works.

What happened: the refused prompt stayed in the conversation. Pi sends the whole
conversation each time, so the gateway found the same text again and refused
"hello" as well. Only `/new` helped.

This one has a fix here, a Pi extension in the agent bundle
(`trial/agent/.pi/extensions/blocked-prompt.js`). Omnigent loads it without a patch.

- The person sees the gateway's reason and "Your message was left out of the conversation. You
  can send another one."
- In later requests, what was added since the last good answer is replaced with
  `[Left out: the gateway blocked this message.]`. That can be the prompt or a tool's result.
  Summaries of a long conversation are made without the text too.
- If the next message is blocked as well, the blocked text may be in the model's last answer: the
  gateway checks earlier answers and the arguments of tool calls too. That answer is then left
  out as well, and the note says so and asks to send a harmless message again. So blocked text in
  an answer costs two refused messages, and the third one works. If a block still follows, the
  note says to start over with `/new`.
- The refusal is recorded as a normal answer. As an error it would be lost: Omnigent starts Pi
  again after every error and sends it the conversation without failed answers.
- The gateway sends a block as an ordinary `invalid_request_error` with status 400. The extension
  goes by the message, which starts with "Blocked by guardrail", and by the missing
  `x-bifrost-routing-info-provider` header, which shows that no model was asked. If the gateway
  changes that wording, the recovery stops working.
- If a rule blocks the model's answer, the turn ends with an error that gives the reason and says
  that the message wasn't blocked. The prompt stays in the conversation, and the next one works.

What it doesn't solve:

- Someone who sends two blocked prompts in a row loses the model's last answer from the
  conversation, although it was fine. The person still sees it on the screen.
- Blocked text further back than the last answer, for example after a rule was added during the
  conversation, isn't left out. That still needs `/new`.
- A message sent while the model is answering is stored by Omnigent before that answer. If it was
  blocked, the prompt that was being answered is left out with it once Pi is started again.
- Pi's `/tree` can summarise a branch that is left. That summary is made with the blocked text, so
  the gateway would refuse it (from reading Pi's code, not tried). `/tree` can't be reached
  through Omnigent.
- If a blocked prompt has a line that starts with `user: ` or `assistant: `, such as a pasted
  chat, part of it can come back when Pi is started again.
- An earlier prompt that got no answer, for example because the gateway was offline, is left out
  together with the blocked one.
- A rule that can't be checked and therefore blocks looks the same, so that prompt is left out too.
- The text stays in Omnigent's own history on the computer, and in the gateway's log.

Tests: `trial/tests/test_blocked_prompt.py`, and with the real gateway the tests in
`trial/tests/test_real_gateway.py` whose names start with `test_conversation_goes_on_after`, and
`test_blocked_answer_keeps_the_prompt`. By hand on Linux also in Omnigent's chat screen, with Pi
killed between two prompts, and with a blocked message sent during an answer.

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
