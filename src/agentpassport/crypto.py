"""Cryptographic primitives for AgentPassport.

Only maintained, reviewed primitives from ``cryptography`` are used: Ed25519 for
signatures and AES-256-GCM for at-rest encryption of platform-managed issuer keys.
No custom cryptographic construction is implemented here — this module is a thin,
well-tested wrapper with strict encodings and domain separation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_ALGORITHM = "ed25519"
SIGNATURE_ENCODING = "base64url"
MASTER_KEY_BYTES = 32


# --------------------------------------------------------------------------- encoding


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for every signed structure.

    Keys are sorted, separators are compact, non-ASCII is preserved as UTF-8.
    Floats are rejected: signed payloads must use integers to avoid
    cross-language float formatting mismatches (amounts are decimal strings).
    """
    def _check(v: Any) -> None:
        if isinstance(v, float):
            raise TypeError("canonical_json rejects floats; use decimal strings or integers")
        if isinstance(v, dict):
            for k, val in v.items():
                if not isinstance(k, str):
                    raise TypeError("canonical_json requires string keys")
                _check(val)
        elif isinstance(v, (list, tuple)):
            for item in v:
                _check(item)

    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    """Base64url without padding — used for keys and signatures in API payloads."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# --------------------------------------------------------------------------- Ed25519


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 key pair. Returns (private_key, public_key_b64)."""
    priv = Ed25519PrivateKey.generate()
    return priv, public_key_b64(priv)


def public_key_b64(priv: Ed25519PrivateKey) -> str:
    raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return b64e(raw)


def export_private_key(priv: Ed25519PrivateKey) -> str:
    """Export raw 32-byte private key seed as base64url. Treat as secret material."""
    raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return b64e(raw)


def load_private_key(secret_b64: str) -> Ed25519PrivateKey:
    raw = b64d(secret_b64)
    if len(raw) != 32:
        raise ValueError("invalid Ed25519 private key length")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key(public_b64: str) -> Ed25519PublicKey:
    raw = b64d(public_b64)
    if len(raw) != 32:
        raise ValueError("invalid Ed25519 public key length")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_bytes(priv: Ed25519PrivateKey, message: bytes) -> str:
    """Sign raw bytes, returning a base64url signature."""
    return b64e(priv.sign(message))


def verify_bytes(public_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify a signature. Returns False on any malformed input — never raises."""
    try:
        pub = load_public_key(public_b64)
        pub.verify(b64d(signature_b64), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def key_fingerprint(public_b64: str) -> str:
    """Stable short fingerprint for a public key: ``ed25519:<16 hex>``."""
    return f"{KEY_ALGORITHM}:{sha256_hex(b64d(public_b64))[:16]}"


# --------------------------------------------------------------------------- symmetric encryption


def derive_master_key(secret: str) -> bytes:
    """Derive a 32-byte key from an arbitrary secret string (high-entropy expected)."""
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_secret(master_key: bytes, plaintext: bytes) -> str:
    """AES-256-GCM encrypt; returns base64url(nonce || ciphertext)."""
    nonce = os.urandom(12)
    ct = AESGCM(master_key).encrypt(nonce, plaintext, b"agentpassport-secret-v1")
    return b64e(nonce + ct)


def decrypt_secret(master_key: bytes, token: str) -> bytes:
    raw = b64d(token)
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(master_key).decrypt(nonce, ct, b"agentpassport-secret-v1")


# --------------------------------------------------------------------------- tokens and passwords


def generate_api_key() -> tuple[str, str, str]:
    """Return (full_key, prefix, sha256_hash). Full key is shown once."""
    full = "ap_" + secrets.token_urlsafe(32)
    prefix = full[:12]
    return full, prefix, sha256_hex(full.encode("utf-8"))


def hash_token(token: str) -> str:
    return sha256_hex(token.encode("utf-8"))


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_password(password: str) -> str:
    """Store a scrypt hash with a random salt: scrypt$n$r$p$salt$hash."""
    salt = os.urandom(16)
    n, r, p = 2**14, 8, 1
    dk = Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))
    return f"scrypt${n}${r}${p}${b64e(salt)}${b64e(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_s, hash_s = stored.split("$")
        if scheme != "scrypt":
            return False
        dk = Scrypt(salt=b64d(salt_s), length=32, n=int(n_s), r=int(r_s), p=int(p_s)).derive(
            password.encode("utf-8")
        )
        return secrets.compare_digest(dk, b64d(hash_s))
    except Exception:
        return False
