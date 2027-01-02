"""Platform wiring: one object that owns the database and every service.

The API layer, the CLI and the test-suite all construct a ``Platform`` and use
the services directly, which keeps behaviour identical across surfaces.
"""

from __future__ import annotations

from .authz.capabilities import CapabilityService
from .authz.engine import DecisionEngine
from .authz.policy import PolicyService
from .billing import BillingService
from .config import Settings
from .control import ControlService
from .crypto import decrypt_secret
from .db import Database
from .errors import ValidationError
from .evidence.ledger import EvidenceLedger
from .federation import FederationService
from .gateway import GatewayService
from .identity import IdentityService
from .keys import PlatformKeys
from .tools import ToolService
from .trust.engine import TrustEngine


class Platform:
    def __init__(self, settings: Settings | None = None, db: Database | None = None):
        self.settings = settings or Settings.from_env()
        if db is not None:
            self.db = db
        else:
            from .db_postgres import open_database

            self.db = open_database(self.settings)
        self.keys = PlatformKeys(self.db, self.settings)
        self.ledger = EvidenceLedger(self.db, self.keys)
        self.billing = BillingService(self)
        self.control = ControlService(self)
        self.trust = TrustEngine(self)
        self.capabilities = CapabilityService(self)
        self.policies = PolicyService(self)
        self.engine = DecisionEngine(self)
        self.tools = ToolService(self)
        self.federation = FederationService(self)
        self.gateway = GatewayService(self)
        self.identity = IdentityService(self)

    def issue_key(self, issuer_id: str):
        """Decrypt the private key of a platform-managed organisation issuer."""
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM issuers WHERE id = ?", (issuer_id,)).fetchone()
        if not row:
            raise ValidationError("issuer not found", code="issuer_not_found")
        if row["managed_by"] != "platform" or not row["private_key_enc"]:
            raise ValidationError("issuer is externally managed; the platform holds no private key for it")
        from .crypto import load_private_key
        return load_private_key(decrypt_secret(self.keys.master, row["private_key_enc"]).decode())

    def close(self) -> None:
        if self.db._memory_conn is not None:
            self.db._memory_conn.close()
            self.db._memory_conn = None
