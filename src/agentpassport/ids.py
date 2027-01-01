"""Identifier generation with human-readable type prefixes."""

from __future__ import annotations

import secrets

_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"


def _rand(n: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def new_id(prefix: str, length: int = 20) -> str:
    """Return a prefixed, unguessable identifier, e.g. ``agt_7f3k...``."""
    return f"{prefix}_{_rand(length)}"


def new_org_id() -> str:
    return new_id("org")


def new_agent_id() -> str:
    return new_id("agt")


def new_user_id() -> str:
    return new_id("usr")


def new_key_id() -> str:
    return new_id("key", 12)


def new_issuer_id() -> str:
    return new_id("isr")


def new_policy_id() -> str:
    return new_id("pol")


def new_decision_id() -> str:
    return new_id("dec")


def new_capability_id() -> str:
    return new_id("cap")


def new_approval_id() -> str:
    return new_id("apr")


def new_evidence_id() -> str:
    return new_id("evd")


def new_receipt_id() -> str:
    return new_id("rcp")


def new_epoch_id() -> str:
    return new_id("epc")


def new_tool_id() -> str:
    return new_id("tol")


def new_tool_id_safe() -> str:
    return new_id("tol")


def new_incident_id() -> str:
    return new_id("inc")


def new_apikey_id() -> str:
    return new_id("ak")


def new_invoice_id() -> str:
    return new_id("inv")


def new_session_id() -> str:
    return new_id("ses", 24)


def new_challenge_id() -> str:
    return new_id("chl")
