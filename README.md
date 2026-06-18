<div align="center">

<img src="docs/banner.svg" alt="Zero-Server Form Fortress — your forms, your keys, zero middleman, zero cost" width="100%" />

# ⛨ Zero-Server Form Fortress

### Self-hosted, zero-knowledge form infrastructure.
**No middleman server. $0 running cost. 0 bytes leaked to third parties — by cryptography, not by promise.**

`AES-256-GCM` + `RSA-OAEP-256` · WebCrypto end-to-end · FastAPI · SQLite / PostgreSQL

[![CI](https://github.com/NagaYu/zero-server-form/actions/workflows/ci.yml/badge.svg)](https://github.com/NagaYu/zero-server-form/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00d3ff)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-8a7bff)](requirements.txt)
[![Running cost](https://img.shields.io/badge/running%20cost-%240.00-36e2a4)](#-for-acquirers--the-asset-thesis)

</div>

---

## What this is

Every hosted form tool — Typeform, HubSpot Forms, Jotform, Formstack — works the same way: your
visitors' personal data flows **through the vendor's cloud**, where it is decrypted, stored, indexed,
and billed to you monthly. You pay forever, and you carry the breach liability for data you never
needed to hand over.

**Zero-Server Form Fortress inverts the model.**

1. A ~4 KB vanilla-JS SDK (`fortress.js`) is embedded on your site.
2. When a visitor submits, the SDK generates a fresh **AES-256-GCM** key in the browser, encrypts the
   payload, and wraps that key with **your** RSA public key (`RSA-OAEP-256`) — all via the browser's
   native **WebCrypto** API.
3. The resulting **ciphertext** is POSTed *directly* to **your** collector. There is no Fortress relay,
   no SaaS middleman, nothing in the data path that you do not own.
4. Your collector — running on your own box — unwraps the key with your **private key**, decrypts
   in-memory, and writes to **your** database (SQLite by default, PostgreSQL optionally).

The private key never leaves your host. The vendor cloud sees nothing because there is no vendor cloud.
Running cost is genuinely **$0.00** — it's your own process and your own disk.

```
┌──────────┐   AES-GCM + RSA-OAEP    ╳ no relay ╳    ┌─────────────────┐
│ Visitor  │ ───────────────────────────────────────▶│ YOUR collector  │
│ browser  │   { k, iv, ct }  (pure ciphertext)       │ → YOUR database │
└──────────┘                                          └─────────────────┘
   plaintext lives here only          decrypted in-memory here only
```

## See it in action

<div align="center">
  <img src="docs/demo.svg" alt="Live flow: the browser encrypts the payload, the encrypted packet bypasses any middleman, and lands directly in your own collector and database" width="80%" />
</div>

The management console ships with a **live communication simulator** that animates exactly this:
your data sealed in the browser, routed *around* any central server, and stored in your own DB —
beside a real-time **$0.00 running cost / 100% zero-data-leak** counter.

---

## ⏱ 3-minute install (for everyone)

> Requires Python 3.10+.

**Fastest path — one command** (creates the venv, installs deps, boots the server):

```bash
git clone https://github.com/NagaYu/zero-server-form.git
cd zero-server-form
./run.sh
#    → http://127.0.0.1:8000   (the Management Console)
```

<details><summary>Or do it manually</summary>

```bash
cd zero-server-form
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# On first boot it auto-generates your RSA keypair into ./data/
# (the private key is chmod 600 and never leaves this host).
python -m app.main
```
</details>

Open **http://127.0.0.1:8000**, use the **Form Builder** to pick your fields, copy the generated
snippet, and paste it onto any website:

```html
<!-- Zero-Server Form Fortress -->
<script src="https://forms.yourcompany.com/fortress.js" defer></script>

<form data-fortress
      data-fortress-endpoint="https://forms.yourcompany.com"
      data-fortress-form-id="contact"
      data-fortress-reset>
  <input type="text"  name="name"    placeholder="Name" />
  <input type="email" name="email"   placeholder="Email" />
  <textarea           name="message" placeholder="Message"></textarea>
  <button type="submit">Send</button>
</form>
```

That's it. Submissions now land, encrypted, in your own database. **Nothing to pay, ever.**

> **Production note:** put the collector behind your own HTTPS (a reverse proxy such as Caddy/Nginx,
> or any host that terminates TLS). WebCrypto requires a secure context — HTTPS in production,
> `localhost` for local testing.

---

## How the encryption works (envelope / hybrid)

| Step | Where | Operation |
|------|-------|-----------|
| 1 | Browser | `crypto.subtle.generateKey` → fresh **AES-256-GCM** content key |
| 2 | Browser | `AES-GCM.encrypt(iv, payload)` → ciphertext **`ct`** (with auth tag) |
| 3 | Browser | `RSA-OAEP.encrypt(pubKey, aesKey)` → wrapped key **`k`** |
| 4 | Wire | `POST {v, kid, form_id, k, iv, ct}` — **zero plaintext** crosses the network |
| 5 | Your host | `RSA-OAEP.decrypt(privKey, k)` → AES key → `AES-GCM.decrypt` → payload |
| 6 | Your host | local anti-spam validation → async background write to your DB |

The WebCrypto AES-GCM output (`ciphertext‖tag`) is byte-compatible with Python's
`cryptography` `AESGCM.decrypt`, and both sides use `RSA-OAEP` with `MGF1(SHA-256)` — so the browser
and the server interoperate with no custom framing.

### Built-in, CPU-cheap anti-abuse
- **Honeypot field** (`_fortress_hp`) auto-injected by the SDK; bots that fill it are silently dropped.
- **Hard size cap** on the encrypted packet (default 256 KB) checked *before* any crypto work.
- **Field-count and per-field length limits.**
- Rejections cost ~zero CPU, so abusive traffic can't burn your box.

### Crash-proof under load
Decryption + validation happen on the request path (bounded, fast); the database write is dispatched
to a `BackgroundTask`, so the event loop is free to accept the next request immediately. A single
async worker absorbs large concurrent bursts without blocking. `CORS allow_origins=["*"]` is set by
design — the body is end-to-end encrypted and the public endpoints are write-only, so wide
embeddability is safe.

---

## Configuration

All optional — sensible zero-config defaults ship out of the box.

| Env var | Default | Purpose |
|---------|---------|---------|
| `FORTRESS_DATABASE_URL` | local SQLite | e.g. `postgresql+asyncpg://user:pass@host/db` |
| `FORTRESS_DATA_DIR` | `./data` | where keys + SQLite live (mount a volume) |
| `FORTRESS_ADMIN_TOKEN` | _unset_ | if set, guards `/fortress/v1/stats` & `/submissions` (send as `X-Fortress-Token`) |
| `FORTRESS_MAX_PACKET_BYTES` | `262144` | reject larger encrypted packets |
| `FORTRESS_MAX_FIELD_CHARS` | `5000` | per-field length cap |
| `FORTRESS_HOST` / `FORTRESS_PORT` | `127.0.0.1` / `8000` | bind address |

### API surface
| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Management & Simulator console |
| `GET` | `/fortress.js` | The embeddable SDK |
| `GET` | `/fortress/v1/pubkey` | Your RSA public key (SPKI, base64) |
| `POST`| `/fortress/v1/collect` | Ingest one encrypted submission |
| `GET` | `/fortress/v1/stats` | Counters for the ROI display (admin) |
| `GET` | `/fortress/v1/submissions` | Read decrypted rows from your DB (admin) |
| `GET` | `/health` | Liveness + active key id |

---

## 💰 For acquirers — the asset thesis

> *The most profitable self-hosted form infrastructure on Earth: it eliminates both the recurring SaaS
> bill and the personal-data breach liability — at the same time.*

**The two structural problems with every incumbent form vendor:**
1. **Recurring cost.** They meter responses and charge $39–$800+/month, forever.
2. **Breach liability.** Customer PII transits and rests in the vendor's cloud — a permanent,
   expanding attack surface and a regulatory (GDPR/CCPA) exposure for every customer.

**Zero-Server Form Fortress deletes both at once** by making the data path go *around* any central
server. Strategic value:

- **Near-100% gross margin.** There is no per-customer cloud to operate — customers self-host. The
  product is the SDK + collector + console, distributed as code. COGS trends to zero.
- **A category wedge against SaaS form tools.** "Your forms, your keys, $0/mo, zero-data-leak by
  cryptography" is a one-line pitch to every privacy-sensitive buyer (healthcare, legal, finance, EU).
- **Natural platform fit.** Drops cleanly into the offering of a Vercel/Netlify/Cloudflare-class host,
  a web-builder platform, or a security fund's portfolio as a zero-trust data-collection primitive.
- **Defensible by design.** The trust story is verifiable: open the network tab and watch ciphertext
  leave the browser. Security teams approve it because there's nothing to approve — no third party
  ever holds the data.
- **Compliance-friendly out of the box.** Data residency is wherever the customer hosts; the vendor is
  never a data processor. That collapses DPA/sub-processor overhead for buyers.

The console's live ROI counter makes the economics visceral: every submission scrolls up the SaaS
spend it just avoided, beside a permanent **`$0.00 Running Cost / 100% Zero-Data Leak`** status.

---

## Project layout

```
zero-server-form/
├── app/
│   ├── main.py              # FastAPI collector core + console host
│   ├── static/
│   │   └── fortress.js      # ~4 KB embeddable Zero-Data Bridge SDK
│   └── templates/
│       └── index.html       # Management & Simulator console (dark UI)
├── tests/                   # crypto round-trip + anti-abuse test suite
├── data/                    # auto-created: RSA keypair + SQLite (gitignored)
├── run.sh                   # one-command launcher
├── requirements.txt         # runtime deps
├── requirements-dev.txt     # + pytest / httpx
├── .env.example             # optional configuration reference
├── LICENSE                  # MIT
└── README.md
```

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite seals payloads exactly the way the browser SDK does and asserts the
server decrypts them correctly, that the honeypot/size limits reject abuse, that
tampered ciphertext fails GCM authentication, and that **no plaintext ever
appears in the sealed envelope**. CI runs it on Python 3.10–3.13.

## Security model & limits (honest version)

- **End-to-end confidentiality** holds against any network observer and against the absence of a
  middleman — plaintext only ever exists in the visitor's tab and in your collector's memory.
- **The SDK is delivered as JavaScript**, so it does not defend against an attacker who has already
  compromised your site's served code (no client-side crypto can). Serve `fortress.js` from a host you
  control and over HTTPS.
- **Authenticity of submissions** is not asserted — like any public form, anyone can POST. Use the
  honeypot, size caps, and add your own rate-limiting / CAPTCHA at the proxy if you need it.
- **Back up `data/fortress_private_key.pem`.** Lose it and historical ciphertext (and any
  re-sealed-for-that-key traffic) is unrecoverable. That's the point.

## License

MIT.
