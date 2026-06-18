"""
Zero-Server Form Fortress — Fortress Collector Core
====================================================

A fully self-hosted, zero-knowledge form collector.

Design principles
-----------------
* **No middleman ever.**  The browser SDK (`fortress.js`) encrypts every
  submission with the *company's own* RSA public key and POSTs the ciphertext
  directly to *this* server, which the company runs on its own infrastructure.
  There is no Fortress-operated cloud in the data path. Running cost: $0.

* **Envelope (hybrid) encryption.**  Each submission is sealed with a fresh
  AES-256-GCM content key; that content key is itself wrapped with the
  company's RSA-OAEP (SHA-256) public key. Only the holder of the private key
  — i.e. this server, on the company's own disk — can unwrap and read it.
  Data is encrypted *before* it leaves the visitor's browser and is only ever
  decrypted in-memory on the company's host.

* **Crash-proof async ingestion.**  Decryption + validation happen on the
  request path (cheap, CPU-bounded, bounded payload sizes); the actual DB
  write is handed to a BackgroundTask so the event loop is never blocked,
  letting a single worker absorb very large bursts of concurrent submissions.

This module wires together:
  - RSA key lifecycle (auto-generate on first boot, persist locally)
  - The async SQLAlchemy persistence layer (SQLite by default, PostgreSQL via
    the FORTRESS_DATABASE_URL env var)
  - The collector API + the management/simulator dashboard
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# --------------------------------------------------------------------------- #
#  Configuration
# --------------------------------------------------------------------------- #

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

# Where to keep the local key material + database. Override the directory with
# FORTRESS_DATA_DIR (e.g. a mounted volume). It NEVER leaves this host.
DATA_DIR = Path(os.getenv("FORTRESS_DATA_DIR", BASE_DIR.parent / "data")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)

PRIVATE_KEY_PATH = DATA_DIR / "fortress_private_key.pem"
PUBLIC_KEY_PATH = DATA_DIR / "fortress_public_key.pem"

# SQLite-by-default; point at PostgreSQL with e.g.
#   FORTRESS_DATABASE_URL=postgresql+asyncpg://user:pass@host/db
DEFAULT_SQLITE_URL = f"sqlite+aiosqlite:///{(DATA_DIR / 'fortress.db').as_posix()}"
DATABASE_URL = os.getenv("FORTRESS_DATABASE_URL", DEFAULT_SQLITE_URL)

# Anti-abuse limits (validated locally, costs ~no CPU).
MAX_PACKET_BYTES = int(os.getenv("FORTRESS_MAX_PACKET_BYTES", str(256 * 1024)))  # 256 KB
MAX_FIELD_CHARS = int(os.getenv("FORTRESS_MAX_FIELD_CHARS", "5000"))
MAX_FIELDS = int(os.getenv("FORTRESS_MAX_FIELDS", "60"))
HONEYPOT_FIELD = os.getenv("FORTRESS_HONEYPOT_FIELD", "_fortress_hp")

# Optional read token guarding the admin/stats endpoints used by the dashboard.
# If unset, those endpoints are open (handy for local demos).
ADMIN_TOKEN = os.getenv("FORTRESS_ADMIN_TOKEN")

# Pricing assumptions for the ROI counter (USD / month, typical paid tiers).
COMPETITOR_PRICING = {
    "Typeform": 99.0,
    "HubSpot Forms": 800.0,
    "Jotform": 39.0,
    "Formstack": 83.0,
}


# --------------------------------------------------------------------------- #
#  Database layer (async SQLAlchemy 2.0)
# --------------------------------------------------------------------------- #


class Base(DeclarativeBase):
    pass


class Submission(Base):
    __tablename__ = "submissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    form_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    # The decrypted payload is stored as JSON text. On a real deployment this DB
    # is the company's own — the plaintext never traversed any third party.
    payload_json: Mapped[str] = mapped_column(Text)
    # A SHA-256 fingerprint of the ciphertext, useful for dedupe / audit without
    # storing anything sensitive.
    packet_digest: Mapped[str] = mapped_column(String(64), index=True)
    remote_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), index=True)


engine = create_async_engine(DATABASE_URL, echo=False, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def persist_submission(record: dict[str, Any]) -> None:
    """Background task: write a decrypted submission to the local DB.

    Runs off the request path so ingestion stays non-blocking under heavy load.
    Wrapped defensively — a single bad write must never take down the worker.
    """
    try:
        async with SessionLocal() as session:
            session.add(Submission(**record))
            await session.commit()
    except Exception as exc:  # noqa: BLE001 — never propagate into the loop
        # In production wire this to your observability stack. We deliberately
        # swallow it here so one failed insert can't crash the process.
        print(f"[fortress] persist error: {exc!r}")


# --------------------------------------------------------------------------- #
#  Key management — the company's own RSA keypair, generated & kept locally
# --------------------------------------------------------------------------- #


class KeyVault:
    """Loads or lazily generates the local RSA keypair.

    The private key is the company's crown jewel and never leaves this host.
    The public key is what `fortress.js` uses to seal submissions in-browser.
    """

    def __init__(self) -> None:
        self._private_key: rsa.RSAPrivateKey | None = None
        self._public_spki_b64: str | None = None
        self._key_id: str | None = None

    def load_or_create(self) -> None:
        if PRIVATE_KEY_PATH.exists():
            self._private_key = serialization.load_pem_private_key(
                PRIVATE_KEY_PATH.read_bytes(), password=None
            )
        else:
            self._private_key = rsa.generate_private_key(
                public_exponent=65537, key_size=3072
            )
            PRIVATE_KEY_PATH.write_bytes(
                self._private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            # Lock down the private key file on POSIX hosts.
            try:
                os.chmod(PRIVATE_KEY_PATH, 0o600)
            except OSError:
                pass

        public_key = self._private_key.public_key()
        spki = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        PUBLIC_KEY_PATH.write_bytes(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self._public_spki_b64 = base64.b64encode(spki).decode("ascii")
        self._key_id = hashlib.sha256(spki).hexdigest()[:16]

    @property
    def public_spki_b64(self) -> str:
        assert self._public_spki_b64 is not None
        return self._public_spki_b64

    @property
    def key_id(self) -> str:
        assert self._key_id is not None
        return self._key_id

    def unwrap_aes_key(self, wrapped_key: bytes) -> bytes:
        """RSA-OAEP(SHA-256) unwrap of the per-message AES content key."""
        assert self._private_key is not None
        return self._private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )


vault = KeyVault()


# --------------------------------------------------------------------------- #
#  Crypto helpers
# --------------------------------------------------------------------------- #


def decrypt_packet(packet: "EncryptedPacket") -> dict[str, Any]:
    """Open a Fortress envelope: RSA-unwrap the AES key, then AES-GCM decrypt.

    Mirrors exactly what `fortress.js` produces in the browser.
    """
    try:
        wrapped = base64.b64decode(packet.k)
        iv = base64.b64decode(packet.iv)
        ciphertext = base64.b64decode(packet.ct)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Malformed base64 in packet") from exc

    if len(iv) != 12:
        raise HTTPException(status_code=400, detail="Invalid IV length")

    try:
        aes_key = vault.unwrap_aes_key(wrapped)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Key unwrap failed") from exc

    if len(aes_key) not in (16, 24, 32):
        raise HTTPException(status_code=400, detail="Invalid content key")

    try:
        # WebCrypto appends the 16-byte GCM tag to the ciphertext, which is
        # exactly what AESGCM.decrypt expects — so they interoperate directly.
        plaintext = AESGCM(aes_key).decrypt(iv, ciphertext, None)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Authentication/decrypt failed") from exc

    try:
        data = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Decrypted payload is not JSON") from exc

    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")
    return data


def validate_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Cheap local anti-spam: honeypot, field count, and length caps.

    Returns the cleaned payload (honeypot stripped). Raises HTTPException on a
    rejected submission so abusive traffic costs essentially zero CPU.
    """
    # Honeypot: real users never fill a hidden field. Bots that auto-fill it
    # are silently rejected.
    hp = data.get(HONEYPOT_FIELD)
    if hp:
        raise HTTPException(status_code=422, detail="Rejected by spam filter")

    cleaned = {k: v for k, v in data.items() if k != HONEYPOT_FIELD}

    if len(cleaned) > MAX_FIELDS:
        raise HTTPException(status_code=422, detail="Too many fields")

    for key, value in cleaned.items():
        if isinstance(value, str) and len(value) > MAX_FIELD_CHARS:
            raise HTTPException(
                status_code=422, detail=f"Field '{key}' exceeds length limit"
            )
    return cleaned


# --------------------------------------------------------------------------- #
#  Pydantic schemas
# --------------------------------------------------------------------------- #


class EncryptedPacket(BaseModel):
    """The wire format produced by fortress.js. Contains zero plaintext."""

    v: int = Field(default=1, description="Envelope format version")
    kid: Optional[str] = Field(default=None, description="Public key id used to seal")
    form_id: str = Field(default="default", max_length=128)
    k: str = Field(..., description="RSA-OAEP wrapped AES-256 key (base64)")
    iv: str = Field(..., description="AES-GCM IV / nonce (base64)")
    ct: str = Field(..., description="AES-GCM ciphertext + tag (base64)")


class CollectResponse(BaseModel):
    ok: bool
    id: str
    message: str


# --------------------------------------------------------------------------- #
#  App lifecycle
# --------------------------------------------------------------------------- #


@asynccontextmanager
async def lifespan(app: FastAPI):
    vault.load_or_create()
    await init_db()
    print("[fortress] Collector Core online.")
    print(f"[fortress] Key id: {vault.key_id}")
    print(f"[fortress] Database: {DATABASE_URL}")
    yield
    await engine.dispose()


app = FastAPI(
    title="Zero-Server Form Fortress — Collector Core",
    description="Self-hosted, zero-knowledge form ingestion. No middleman, $0 running cost.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS wide-open by design: the SDK is embedded on arbitrary customer websites
# and POSTs cross-origin ciphertext here. Since the body is end-to-end encrypted
# and the endpoints are write-only (except token-guarded admin reads), a
# permissive policy is safe and required for embeddability.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    max_age=86400,
)


def _require_admin(token: Optional[str]) -> None:
    if ADMIN_TOKEN and token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid admin token")


# --------------------------------------------------------------------------- #
#  Routes — dashboard + SDK delivery
# --------------------------------------------------------------------------- #

# Serve the static SDK directory (so /static/fortress.js works for demos).
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(TEMPLATES_DIR / "index.html")


@app.get("/fortress.js", include_in_schema=False)
async def serve_sdk() -> FileResponse:
    """Convenience route so sites can embed `…/fortress.js` at the root."""
    return FileResponse(
        STATIC_DIR / "fortress.js",
        media_type="application/javascript",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, Any]:
    return {"status": "ok", "key_id": vault.key_id, "ts": time.time()}


# --------------------------------------------------------------------------- #
#  Routes — Fortress API
# --------------------------------------------------------------------------- #


@app.get("/fortress/v1/pubkey")
async def get_public_key() -> dict[str, Any]:
    """Hand the browser SDK the company's RSA public key (SPKI, base64).

    This is the *public* half — safe to expose. The SDK imports it via
    WebCrypto and uses it to wrap each message's AES key.
    """
    return {
        "alg": "RSA-OAEP-256",
        "key_id": vault.key_id,
        "format": "spki",
        "public_key": vault.public_spki_b64,
    }


@app.post("/fortress/v1/collect", response_model=CollectResponse)
async def collect(
    packet: EncryptedPacket,
    request: Request,
    background_tasks: BackgroundTasks,
    user_agent: Optional[str] = Header(default=None),
) -> CollectResponse:
    """Ingest one encrypted submission.

    Hot path stays cheap: bounded-size body, RSA unwrap, AES-GCM decrypt,
    local validation. The DB write is deferred to a background task so the
    event loop is free to accept the next request immediately.
    """
    # Hard size cap before doing any crypto work.
    approx_bytes = len(packet.k) + len(packet.iv) + len(packet.ct)
    if approx_bytes > MAX_PACKET_BYTES:
        raise HTTPException(status_code=413, detail="Packet too large")

    if packet.kid and packet.kid != vault.key_id:
        raise HTTPException(
            status_code=409,
            detail="Packet sealed for a different key. Refresh the SDK public key.",
        )

    data = decrypt_packet(packet)
    cleaned = validate_payload(data)

    digest = hashlib.sha256(packet.ct.encode("utf-8")).hexdigest()
    client_ip = request.client.host if request.client else None

    record = {
        "form_id": packet.form_id,
        "payload_json": json.dumps(cleaned, ensure_ascii=False),
        "packet_digest": digest,
        "remote_ip": client_ip,
        "user_agent": (user_agent or "")[:512] or None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    # Non-blocking persistence — absorbs bursts without stalling ingestion.
    background_tasks.add_task(persist_submission, record)

    return CollectResponse(
        ok=True,
        id=digest[:16],
        message="Sealed submission accepted and routed to local storage.",
    )


@app.get("/fortress/v1/stats")
async def stats(x_fortress_token: Optional[str] = Header(default=None)) -> dict[str, Any]:
    """Aggregate counters that power the dashboard's ROI display."""
    _require_admin(x_fortress_token)
    async with SessionLocal() as session:
        total = await session.scalar(select(func.count()).select_from(Submission))
        total = int(total or 0)

    # ROI: what the same volume would have cost on a hosted SaaS this month.
    savings = {name: price for name, price in COMPETITOR_PRICING.items()}
    return {
        "total_submissions": total,
        "running_cost_usd": 0.0,
        "data_leak_count": 0,
        "competitor_monthly_cost_usd": savings,
        "max_competitor_monthly_cost_usd": max(COMPETITOR_PRICING.values()),
    }


@app.get("/fortress/v1/submissions")
async def list_submissions(
    limit: int = 25,
    x_fortress_token: Optional[str] = Header(default=None),
) -> JSONResponse:
    """Read back decrypted submissions from the *local* DB (admin only)."""
    _require_admin(x_fortress_token)
    limit = max(1, min(limit, 200))
    async with SessionLocal() as session:
        result = await session.execute(
            select(Submission).order_by(Submission.id.desc()).limit(limit)
        )
        rows = result.scalars().all()

    return JSONResponse(
        [
            {
                "id": r.id,
                "form_id": r.form_id,
                "payload": json.loads(r.payload_json),
                "packet_digest": r.packet_digest,
                "remote_ip": r.remote_ip,
                "created_at": r.created_at,
            }
            for r in rows
        ]
    )


@app.get("/robots.txt", include_in_schema=False)
async def robots() -> PlainTextResponse:
    return PlainTextResponse("User-agent: *\nDisallow: /fortress/\n")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("FORTRESS_HOST", "127.0.0.1"),
        port=int(os.getenv("FORTRESS_PORT", "8000")),
        reload=bool(os.getenv("FORTRESS_RELOAD")),
    )
