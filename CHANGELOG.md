# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-06-18

### Added
- **Zero-Data Bridge SDK** (`app/static/fortress.js`): ~4 KB dependency-free
  vanilla-JS library. Auto-attaches to `data-fortress` forms, encrypts each
  submission in-browser with WebCrypto (AES-256-GCM content key wrapped via
  RSA-OAEP-256), and POSTs pure ciphertext directly to the self-hosted collector.
  Auto-injected honeypot field for spam resistance.
- **Fortress Collector Core** (`app/main.py`): self-hostable FastAPI service.
  Auto-generates and locally persists the RSA keypair on first boot, decrypts
  in-memory, validates (honeypot, field/length/size caps), and writes
  asynchronously via `BackgroundTasks` to SQLite (default) or PostgreSQL.
- **Management & Simulator console** (`app/templates/index.html`): dark-mode
  dashboard with a form builder / code generator, a live communication
  simulator that visualizes the encrypt → direct-send → local-store path, and a
  real-time ROI / "$0.00 running cost / 100% zero-data-leak" counter.
- Test suite (`tests/`) covering the full crypto round-trip and every
  anti-abuse rejection path; GitHub Actions CI across Python 3.10–3.13.
- One-command launcher (`run.sh`), MIT license, and project documentation
  (README, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, `.env.example`).

[1.0.0]: https://github.com/NagaYu/zero-server-form/releases/tag/v1.0.0
