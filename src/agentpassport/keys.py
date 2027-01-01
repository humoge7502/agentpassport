"""Platform-held signing keys (evidence ledger + gateway receipts).

Both are Ed25519 keys generated on first boot. Private keys are encrypted at
rest with the master key (AES-256-GCM). In production the master key must come
from ``AGENTPASSPORT_MASTER_KEY`` (or an external KMS via a future adapter).
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import Settings
from .crypto import (
    decrypt_secret,
    derive_master_key,
    encrypt_secret,
    export_private_key,
    generate_keypair,
    load_private_key,
    sign_bytes,
    verify_bytes,
)
from .db import Database, iso

EVIDENCE_KEY_ID = "pk_evidence"
GATEWAY_KEY_ID = "pk_gateway"


class PlatformKeys:
    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.master = derive_master_key(settings.master_key_secret)
        self._cache: dict[str, tuple[str, Ed25519PrivateKey]] = {}
        self._ensure(EVIDENCE_KEY_ID, "evidence")
        self._ensure(GATEWAY_KEY_ID, "gateway")

    def _ensure(self, key_id: str, purpose: str) -> None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM platform_keys WHERE purpose = ?", (purpose,)).fetchone()
            if row:
                return
            priv, pub = generate_keypair()
            conn.execute(
                "INSERT INTO platform_keys(id, purpose, public_key, private_key_enc, created_at) VALUES (?,?,?,?,?)",
                (key_id, purpose, pub, encrypt_secret(self.master, export_private_key(priv).encode()), iso()),
            )

    def _load(self, key_id: str) -> tuple[str, Ed25519PrivateKey]:
        if key_id in self._cache:
            return self._cache[key_id]
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM platform_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise RuntimeError(f"platform key {key_id} missing")
        priv = load_private_key(decrypt_secret(self.master, row["private_key_enc"]).decode())
        self._cache[key_id] = (row["public_key"], priv)
        return self._cache[key_id]

    def sign(self, key_id: str, message: bytes) -> str:
        return sign_bytes(self._load(key_id)[1], message)

    def public_key(self, key_id: str) -> str:
        return self._load(key_id)[0]

    def verify(self, key_id: str, message: bytes, signature: str) -> bool:
        return verify_bytes(self._load(key_id)[0], message, signature)
