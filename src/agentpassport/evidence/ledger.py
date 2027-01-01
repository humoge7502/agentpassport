"""Append-only, hash-chained, signed evidence ledger (one chain per organisation)."""

from __future__ import annotations

import sqlite3
from typing import Any

from ..crypto import canonical_json, sha256_hex, sign_bytes, verify_bytes
from ..db import Database, iso, j, pj
from ..errors import ValidationError
from ..ids import new_evidence_id
from ..keys import EVIDENCE_KEY_ID, PlatformKeys

GENESIS_HASH = "0" * 64

EVIDENCE_CLASSES = ("agent_reported", "platform_observed", "tool_confirmed", "independently_verified")

# Reliability weight of each evidence class when computing trust. A valid
# signature proves provenance, never truthfulness of the claim itself.
CLASS_WEIGHTS = {
    "agent_reported": 0.2,
    "platform_observed": 0.5,
    "tool_confirmed": 0.8,
    "independently_verified": 1.0,
}


class EvidenceLedger:
    def __init__(self, db: Database, keys: PlatformKeys):
        self.db = db
        self.keys = keys

    @staticmethod
    def _record_hash(prev_hash: str, record_id: str, rtype: str, subject: str, occurred_at: str, payload_hash: str) -> str:
        material = "|".join([prev_hash, record_id, rtype, subject, occurred_at, payload_hash])
        return sha256_hex(material.encode("utf-8"))

    def append(
        self,
        conn: sqlite3.Connection,
        org_id: str,
        rtype: str,
        payload: dict[str, Any],
        *,
        evidence_class: str = "platform_observed",
        actor: str = "",
        subject: str = "",
        occurred_at: str | None = None,
    ) -> dict[str, Any]:
        """Append inside an existing transaction (caller holds BEGIN IMMEDIATE)."""
        if evidence_class not in EVIDENCE_CLASSES:
            raise ValidationError(f"invalid evidence_class: {evidence_class}")
        if isinstance(actor, tuple):
            actor = ":".join(str(a) for a in actor)
        elif hasattr(actor, "actor_type"):
            actor = f"{getattr(actor, 'actor_type', '')}:{getattr(actor, 'actor_id', '')}"
        elif not isinstance(actor, str):
            actor = str(actor)
        subject = str(subject or "")
        last = conn.execute(
            "SELECT seq, record_hash FROM evidence_records WHERE org_id = ? ORDER BY seq DESC LIMIT 1", (org_id,)
        ).fetchone()
        seq = (last["seq"] + 1) if last else 1
        prev_hash = last["record_hash"] if last else GENESIS_HASH
        record_id = new_evidence_id()
        ts = occurred_at or iso()
        payload_json = j(payload)
        payload_hash = sha256_hex(payload_json.encode("utf-8"))
        record_hash = self._record_hash(prev_hash, record_id, rtype, subject, ts, payload_hash)
        signature = sign_bytes(self._priv(), record_hash.encode("utf-8"))
        conn.execute(
            """INSERT INTO evidence_records
               (record_id, org_id, seq, type, evidence_class, actor, subject, occurred_at, payload,
                payload_hash, prev_hash, record_hash, signature, signer_key_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (record_id, org_id, seq, rtype, evidence_class, actor, subject, ts, payload_json,
             payload_hash, prev_hash, record_hash, signature, EVIDENCE_KEY_ID),
        )
        return {
            "record_id": record_id, "seq": seq, "type": rtype, "evidence_class": evidence_class,
            "occurred_at": ts, "record_hash": record_hash,
        }

    def _priv(self):
        return self.keys._load(EVIDENCE_KEY_ID)[1]

    def get(self, org_id: str, record_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_records WHERE org_id = ? AND record_id = ?", (org_id, record_id)
            ).fetchone()
        return self._decode(row) if row else None

    def list(
        self,
        org_id: str,
        *,
        limit: int = 100,
        before_seq: int | None = None,
        rtype: str | None = None,
        subject: str | None = None,
        evidence_class: str | None = None,
    ) -> list[dict[str, Any]]:
        q = "SELECT * FROM evidence_records WHERE org_id = ?"
        params: list[Any] = [org_id]
        if before_seq is not None:
            q += " AND seq < ?"
            params.append(before_seq)
        if rtype:
            q += " AND type = ?"
            params.append(rtype)
        if subject:
            q += " AND subject = ?"
            params.append(subject)
        if evidence_class:
            q += " AND evidence_class = ?"
            params.append(evidence_class)
        q += " ORDER BY seq DESC LIMIT ?"
        params.append(min(limit, 1000))
        with self.db.read() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._decode(r) for r in rows]

    @staticmethod
    def _decode(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["payload"] = pj(d["payload"], {})
        return d

    def verify_chain(self, org_id: str, *, deep: bool = True) -> dict[str, Any]:
        """Recompute the hash chain and (deep) verify every signature and payload hash."""
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_records WHERE org_id = ? ORDER BY seq ASC", (org_id,)
            ).fetchall()
        prev = GENESIS_HASH
        pub = self.keys.public_key(EVIDENCE_KEY_ID)
        for i, row in enumerate(rows, start=1):
            if row["seq"] != i:
                return {"valid": False, "records": len(rows), "broken_at": row["seq"], "reason": "sequence_gap"}
            if row["prev_hash"] != prev:
                return {"valid": False, "records": len(rows), "broken_at": row["seq"], "reason": "prev_hash_mismatch"}
            expected = self._record_hash(
                row["prev_hash"], row["record_id"], row["type"], row["subject"], row["occurred_at"], row["payload_hash"]
            )
            if expected != row["record_hash"]:
                return {"valid": False, "records": len(rows), "broken_at": row["seq"], "reason": "record_hash_mismatch"}
            if deep:
                payload_hash = sha256_hex(row["payload"].encode("utf-8"))
                if payload_hash != row["payload_hash"]:
                    return {"valid": False, "records": len(rows), "broken_at": row["seq"], "reason": "payload_tamper"}
                if not verify_bytes(pub, row["record_hash"].encode("utf-8"), row["signature"]):
                    return {"valid": False, "records": len(rows), "broken_at": row["seq"], "reason": "invalid_signature"}
            prev = row["record_hash"]
        return {"valid": True, "records": len(rows), "head": prev, "broken_at": None, "reason": None}

    def export(self, org_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_records WHERE org_id = ? ORDER BY seq ASC", (org_id,)
            ).fetchall()
        return {
            "format": "agentpassport-evidence-export-v1",
            "org_id": org_id,
            "exported_at": iso(),
            "chain_head": rows[-1]["record_hash"] if rows else GENESIS_HASH,
            "records": [self._decode(r) for r in rows],
        }

    @staticmethod
    def verify_signature_only(public_key: str, record_hash: str, signature: str) -> bool:
        return verify_bytes(public_key, record_hash.encode("utf-8"), signature)

    @staticmethod
    def canonical(payload: dict[str, Any]) -> bytes:
        return canonical_json(payload)
