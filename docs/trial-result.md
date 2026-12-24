# Trial result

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

The gateway's setting `mcp_disable_auto_tool_inject` turns this off. Tried with
a direct request: the second name was gone and `/mcp` still listed the tool. The
trial runs with the gateway's default, and has no test for this problem: which
way to fix it is a decision for the gateway.

## After a refused prompt, every later prompt in the same Pi conversation is refused

Seen on Linux by hand with the real gateway. It has no test.

Expected: the gateway refuses the prompt that breaks a rule, and the next prompt works.

What happens: the refused prompt stays in the conversation. Pi sends the whole
conversation each time, so the gateway finds the same text again and refuses
"hello" as well. `/new` starts a conversation that works.

## Omnigent's chat screen breaks when it can't download a file from openaipublic.blob.core.windows.net

Seen on Linux by hand, on a computer that blocks this address. It has no test.

After a refused prompt, the chat screen counts tokens itself
(`omnigent/repl/_repl.py`, `_update_context_ring_estimate`). The library it uses,
`tiktoken`, first downloads a word list from that address. If it can't, a Python error
fills the screen with "Press ENTER to continue...". The conversation goes on after that.
This is also a connection to somewhere other than the gateway, although not a model
or MCP request.
