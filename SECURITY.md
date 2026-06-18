# Security Policy

Zero-Server Form Fortress exists to *remove* data-breach risk, so we take the
security of the project itself seriously.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | ✅ |

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/NagaYu/zero-server-form/security/advisories/new)**

Or email the maintainer (see the GitHub profile) with:

- a description of the issue and its impact,
- steps to reproduce (a minimal PoC is ideal),
- affected version / commit.

We aim to acknowledge reports within **72 hours** and to ship a fix or
mitigation as quickly as the severity warrants. We're happy to credit you in the
release notes unless you prefer to remain anonymous.

## Scope & threat model (what the design does and does not protect)

**Protected:**
- **Confidentiality in transit and at the middleman.** Plaintext only exists in
  the visitor's browser tab and in the collector's memory. There is no relay
  server, and the wire payload is end-to-end encrypted (AES-256-GCM with a
  per-message key, wrapped via RSA-OAEP-256).
- **Integrity of each submission.** AES-GCM authentication rejects any tampered
  ciphertext.

**Out of scope (inherent to client-side crypto / public forms):**
- **A compromised host site.** If an attacker can modify the JavaScript your
  site serves, no client-side crypto can save you. Serve `fortress.js` from a
  host you control, over HTTPS, ideally with Subresource Integrity.
- **Submission authenticity / spam.** Like any public form, anyone can POST.
  The built-in honeypot + size caps help; add rate-limiting or CAPTCHA at your
  proxy for hostile environments.
- **Private key custody.** The collector's private key is the trust anchor.
  Protect and back up `data/fortress_private_key.pem`; its compromise breaks
  confidentiality.

## Hardening checklist for operators

- [ ] Terminate TLS in front of the collector (WebCrypto requires a secure context).
- [ ] Restrict and back up `data/` (the private key is `chmod 600` by default).
- [ ] Set `FORTRESS_ADMIN_TOKEN` so `/stats` and `/submissions` aren't world-readable.
- [ ] Put a rate limiter / WAF in front for public deployments.
- [ ] Pin `fortress.js` with Subresource Integrity (SRI) on consumer sites.
