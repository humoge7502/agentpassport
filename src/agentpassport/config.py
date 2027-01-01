"""Runtime configuration loaded from environment variables with validation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEV_MASTER_KEY = "agentpassport-development-master-key-not-for-production"


@dataclass
class Settings:
    env: str = "development"
    database_path: str = "./data/agentpassport.db"
    master_key_secret: str = DEV_MASTER_KEY
    master_key_is_dev_default: bool = True
    host: str = "127.0.0.1"
    port: int = 8000
    public_url: str = "http://127.0.0.1:8000"
    signup_enabled: bool = True
    default_fail_closed: bool = True
    request_max_skew_seconds: int = 300
    nonce_ttl_seconds: int = 600
    challenge_ttl_seconds: int = 120
    agent_session_ttl_seconds: int = 300
    approval_ttl_seconds: int = 3600
    rate_limit_per_minute: int = 600
    receive_webhook_url: str = ""
    cors_origins: list[str] = field(default_factory=list)

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ.get("AGENTPASSPORT_ENV", "development").lower()
        master = os.environ.get("AGENTPASSPORT_MASTER_KEY", "")
        is_default = not master
        if is_default:
            master = DEV_MASTER_KEY
        settings = cls(
            env=env,
            database_path=os.environ.get("AGENTPASSPORT_DB", "./data/agentpassport.db"),
            master_key_secret=master,
            master_key_is_dev_default=is_default,
            host=os.environ.get("AGENTPASSPORT_HOST", "127.0.0.1"),
            port=int(os.environ.get("AGENTPASSPORT_PORT", "8000")),
            public_url=os.environ.get("AGENTPASSPORT_PUBLIC_URL", "http://127.0.0.1:8000"),
            signup_enabled=os.environ.get("AGENTPASSPORT_SIGNUP_ENABLED", "true").lower() == "true",
            default_fail_closed=os.environ.get("AGENTPASSPORT_FAIL_CLOSED", "true").lower() == "true",
            request_max_skew_seconds=int(os.environ.get("AGENTPASSPORT_REQUEST_SKEW", "300")),
            nonce_ttl_seconds=int(os.environ.get("AGENTPASSPORT_NONCE_TTL", "600")),
            rate_limit_per_minute=int(os.environ.get("AGENTPASSPORT_RATE_LIMIT", "600")),
            cors_origins=[o for o in os.environ.get("AGENTPASSPORT_CORS_ORIGINS", "").split(",") if o],
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Fail fast on unsafe production configuration."""
        problems: list[str] = []
        if self.is_production:
            if self.master_key_is_dev_default:
                problems.append("AGENTPASSPORT_MASTER_KEY must be set in production")
            if len(self.master_key_secret) < 32:
                problems.append("AGENTPASSPORT_MASTER_KEY must be at least 32 characters in production")
            if not self.signup_enabled and os.environ.get("AGENTPASSPORT_SIGNUP_ENABLED") is None:
                problems.append("AGENTPASSPORT_SIGNUP_ENABLED must be set explicitly in production")
        if self.request_max_skew_seconds < 30 or self.request_max_skew_seconds > 3600:
            problems.append("AGENTPASSPORT_REQUEST_SKEW must be between 30 and 3600 seconds")
        if problems:
            raise RuntimeError("Invalid configuration: " + "; ".join(problems))

    def ensure_data_dir(self) -> None:
        if self.database_path != ":memory:":
            Path(self.database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
