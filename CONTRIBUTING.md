# Contributing to Zero-Server Form Fortress

Thanks for helping make zero-knowledge form collection the default. 🛡️

## Development setup

```bash
git clone https://github.com/NagaYu/zero-server-form.git
cd zero-server-form
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q          # all tests should pass
./run.sh           # boot the console at http://127.0.0.1:8000
```

## Ground rules

- **Never weaken the crypto path.** The browser must encrypt before anything
  leaves the tab; the server must only ever decrypt in-memory. Plaintext must
  never be logged, cached, or forwarded to a third party.
- **No new heavyweight dependencies** without discussion. The collector core is
  deliberately small (FastAPI + SQLAlchemy + cryptography).
- **Add a test** for any behaviour change. The crypto round-trip and anti-abuse
  paths in `tests/test_fortress.py` are the contract.
- Keep `fortress.js` dependency-free and small — it ships on customer sites.

## Reporting security issues

Please do **not** open a public issue for a vulnerability. Email the maintainers
privately (see repository profile) with details and a reproduction.

## Pull requests

1. Fork & branch from `main`.
2. `pytest -q` must pass (CI runs it on 3.10–3.13).
3. Describe the change and its security implications, if any.
