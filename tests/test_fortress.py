"""End-to-end tests for the Fortress Collector Core.

These prove the central security claim: a payload sealed in the browser with
WebCrypto (AES-256-GCM + RSA-OAEP-256) decrypts correctly on the server, and
every malformed / abusive variant is rejected with the right status — without
ever exposing plaintext on the wire.
"""

import base64
import os


def test_health_and_pubkey(client):
    h = client.get("/health").json()
    assert h["status"] == "ok" and h["key_id"]

    pk = client.get("/fortress/v1/pubkey").json()
    assert pk["alg"] == "RSA-OAEP-256"
    assert pk["format"] == "spki"
    assert base64.b64decode(pk["public_key"])  # valid base64 DER


def test_roundtrip_collect_and_read(client, sealer):
    payload = {"name": "Ada Lovelace", "email": "ada@analytical.engine", "message": "secret"}
    env = sealer(payload, form_id="contact")

    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 200
    assert res.json()["ok"] is True

    rows = client.get("/fortress/v1/submissions?limit=5").json()
    assert rows, "submission should be persisted"
    latest = rows[0]
    assert latest["form_id"] == "contact"
    assert latest["payload"]["name"] == "Ada Lovelace"
    assert latest["payload"]["email"] == "ada@analytical.engine"


def test_honeypot_is_stripped_and_empty_passes(client, sealer):
    # An empty honeypot is fine (real users leave it blank) and must be stripped.
    env = sealer({"name": "Real User", "_fortress_hp": ""})
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 200
    rows = client.get("/fortress/v1/submissions?limit=1").json()
    assert "_fortress_hp" not in rows[0]["payload"]


def test_honeypot_filled_is_rejected(client, sealer):
    env = sealer({"name": "Bot", "_fortress_hp": "http://spam.example"})
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 422


def test_oversized_field_rejected(client, sealer):
    env = sealer({"message": "x" * 50_000})
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 422


def test_wrong_key_id_conflict(client, sealer):
    env = sealer({"name": "x"}, kid="deadbeefdeadbeef")
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 409


def test_malformed_base64_rejected(client, sealer):
    env = sealer({"name": "x"})
    env["k"] = "!!!not-base64!!!"
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 400


def test_bad_iv_length_rejected(client, sealer):
    env = sealer({"name": "x"})
    env["iv"] = base64.b64encode(os.urandom(8)).decode()  # GCM needs 12 bytes
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 400


def test_tampered_ciphertext_fails_auth(client, sealer):
    env = sealer({"name": "x"})
    env["ct"] = base64.b64encode(os.urandom(48)).decode()
    res = client.post("/fortress/v1/collect", json=env)
    assert res.status_code == 400  # GCM authentication failure


def test_no_plaintext_on_the_wire(sealer):
    # The sealed envelope must not contain any readable form value.
    env = sealer({"email": "leak@should.not.appear"})
    blob = (env["k"] + env["iv"] + env["ct"]).lower()
    assert "leak@should.not.appear" not in blob
    assert "leak" not in base64.b64decode(env["ct"]).decode("latin-1").lower()
