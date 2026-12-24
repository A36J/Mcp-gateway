# Gateway client

Desktop client for the gateway. The first stage is a trial: does the bundled agent (Pi) run reliably on Windows through the gateway?
The plan is in `docs/superpowers/plans/`.

## Run the tests

You need Python 3.12 and Node 22.19 or later. In a virtual environment (`python -m venv .venv`, then activate it):

```
pip install -r requirements.txt
python scripts/install_omnigent.py
npm ci
pytest trial -v
```

`install_omnigent.py` installs Omnigent 0.27.0 and applies the patches in `patches/`. Run it again after a patch is added.
