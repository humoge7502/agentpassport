"""Key-provider abstraction for platform key encryption.

Default: local AES-256-GCM using a master key derived from AGENTPASSPORT_MASTER_KEY.
Production path: implement an ExternalKmsProvider (AWS KMS / GCP KMS / Azure Key Vault)
and inject it into PlatformKeys via the ``AGENTPASSPORT_KMS_PROVIDER`` env var.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class KeyProvider:
    name: str = "local-aes-gcm"

    def describe(self) -> dict[str, object]:
        return {"provider": self.name, "external": self.name != "local-aes-gcm"}


class ExternalKmsProvider(KeyProvider):
    """Interface for external managed KMS key wrap/unwrap. Not configured by default."""

    def __init__(self, provider_name: str, key_arn: str) -> None:
        super().__init__(name=provider_name)
        self.key_arn = key_arn

    def describe(self) -> dict[str, object]:
        return {"provider": self.name, "external": True, "key_arn_configured": bool(self.key_arn)}


def get_key_provider() -> KeyProvider:
    provider = os.environ.get("AGENTPASSPORT_KMS_PROVIDER", "").strip().lower()
    if provider:
        return ExternalKmsProvider(provider, os.environ.get("AGENTPASSPORT_KMS_KEY_ARN", ""))
    return KeyProvider()
