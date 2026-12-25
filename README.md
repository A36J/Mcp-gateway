# Gateway client

Desktop client for the gateway. The first stage is a trial: does the bundled agent (Pi) run reliably on Windows through the gateway?
The plan is in `docs/superpowers/plans/`.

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
Build one in a checkout of the gateway's branch `claude/gateway-fork` with `gateway/scripts/build.sh`.

## Try it by hand

`docs/windows-checklist.md` is the checklist for a real Windows 11 computer. It uses `trial/by_hand.py`.
