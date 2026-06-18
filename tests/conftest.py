"""Pytest fixtures: run the app against a throwaway data dir + SQLite file.

We set the env BEFORE importing app.main so the module-level config picks up
the temp paths and never touches a real deployment's keys or database.
"""

import base64
import importlib
import json
import os
import tempfile

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    tmp = tempfile.mkdtemp(prefix="fortress-test-")
    os.environ["FORTRESS_DATA_DIR"] = tmp
    os.environ["FORTRESS_DATABASE_URL"] = f"sqlite+aiosqlite:///{tmp}/test.db"

    # Import (or reimport) the app with the test config applied.
    from app import main as main_module

    importlib.reload(main_module)

    # TestClient drives the lifespan: generates keys, creates tables, and runs
    # BackgroundTasks synchronously after each response (so writes are visible).
    with TestClient(main_module.app) as c:
        yield c


def seal(public_key_spki_b64: str, payload: dict, kid: str = None, form_id: str = "test"):
    """Mirror exactly what the browser SDK (fortress.js) produces."""
    pub = serialization.load_der_public_key(base64.b64decode(public_key_spki_b64))
    aes = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    ct = AESGCM(aes).encrypt(iv, json.dumps(payload).encode(), None)
    wrapped = pub.encrypt(
        aes,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return {
        "v": 1,
        "kid": kid,
        "form_id": form_id,
        "k": base64.b64encode(wrapped).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ct": base64.b64encode(ct).decode(),
    }


@pytest.fixture
def sealer(client):
    info = client.get("/fortress/v1/pubkey").json()

    def _seal(payload, **kw):
        kw.setdefault("kid", info["key_id"])
        return seal(info["public_key"], payload, **kw)

    _seal.key_id = info["key_id"]
    return _seal
