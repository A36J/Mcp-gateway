# Trial result

Problems found inside Omnigent 0.27.0 or Pi 1.11.0. Each has a test marked
`xfail(strict=True)`, which fails the run once the problem is gone.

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
- A headless run replaces the turn's error with the message about 120 seconds
  (`omnigent/chat.py`, `_run_bound_turn`).
