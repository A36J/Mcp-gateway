# Gateway client

Desktop client for the gateway. The first stage is a trial: does the bundled agent (Pi) run reliably on Windows through the gateway?
The plan is in `docs/superpowers/plans/`.

## The connector

`connector/` is a small server on the person's own computer, between the agent and the gateway. The agent gets
its local address and a random token instead of the gateway key. The connector:

- puts the gateway key on each request, and can keep it in the system's credential store and renew it (`connector/keys.py`);
- says "Can't reach the gateway at ..." after about 10 seconds when the gateway is offline;
- passes on only model requests, MCP requests and health checks, and only to that one gateway.

It has no command of its own. The tests and `trial/by_hand.py` start it. What it can't do yet is in `docs/trial-result.md`.

## Run the tests

You need Python 3.12 and Node 22.19 or later. In a virtual environment (`python -m venv .venv`, then activate it):

```
pip install -r requirements.txt
python scripts/install_omnigent.py
npm ci
pytest connector trial -v
```

`install_omnigent.py` installs Omnigent 0.27.0 and applies the patches in `patches/`. Run it again after a patch is added.

The tests in `test_real_gateway.py` are skipped unless `GATEWAY_BIN` is the path of a gateway program.
Build one in a checkout of the gateway's branch `claude/gateway-fork` with `gateway/scripts/build.sh <path of the program>`.

## Try it by hand

```
python -m trial.by_hand gateway <gateway program>
python -m trial.by_hand pi <folder>
```

The first runs a gateway on port 8080 with a practice model, and prints a key for Pi. Enter takes it offline and brings it back.
The second opens Pi in a folder, in another window; it takes that key from the environment variable `GATEWAY_KEY`.

`docs/windows-checklist.md` is the checklist for a real Windows 11 computer. It uses both.

## The desktop app

`desktop/` turns Omnigent's desktop app into ours: see `docs/app-result.md` for what works and how to run its tests.
`server/` has the central server's settings, and `chain/` tests both ends together: see `docs/chain-result.md`.
