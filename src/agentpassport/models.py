"""Pydantic request/response models for the public API and gateway."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

EPOCH_TRIGGERS = (
    "model", "model_version", "system_prompt", "config", "tool_permissions",
    "owner", "organisation", "runtime_env", "issuer", "delegation_chain", "key_material",
)

ROLES = ("OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER")
PLAN_IDS = ("community", "developer", "startup", "business", "enterprise")


# --------------------------------------------------------------------------- auth / control plane


class RegisterOrgRequest(BaseModel):
    org_name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=10, max_length=200)
    name: str = Field(min_length=1, max_length=120)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or " " in v:
            raise ValueError("invalid email")
        return v


class LoginRequest(BaseModel):
    email: str
    password: str


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role: Literal[ROLES] = "VIEWER"  # type: ignore[valid-type]


class InviteUserRequest(BaseModel):
    email: str
    name: str
    password: str = Field(min_length=10, max_length=200)
    role: Literal[ROLES] = "VIEWER"  # type: ignore[valid-type]


class UpdateMemberRequest(BaseModel):
    role: Literal[ROLES]  # type: ignore[valid-type]


class OrgUpdateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    settings: dict[str, Any] | None = None


# --------------------------------------------------------------------------- identity


class RegisterAgentRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    model: str = Field(default="", max_length=120)
    model_version: str = Field(default="", max_length=120)
    framework: str = Field(default="", max_length=120)
    system_prompt_hash: str = Field(default="", max_length=128)
    config_hash: str = Field(default="", max_length=128)
    runtime_env: str = Field(default="", max_length=120)
    labels: list[str] = Field(default_factory=list, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)
    public_key: str | None = None   # client-supplied Ed25519 public key (base64url raw)
    activate: bool = True


class UpdateAgentRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    model: str | None = None
    model_version: str | None = None
    framework: str | None = None
    system_prompt_hash: str | None = None
    config_hash: str | None = None
    runtime_env: str | None = None
    tool_permissions_hash: str | None = None
    labels: list[str] | None = None
    metadata: dict[str, Any] | None = None
    owner_user_id: str | None = None


class RotateKeyRequest(BaseModel):
    public_key: str | None = None   # optional client-supplied new public key


class RevokeAgentRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class ReverifyAgentRequest(BaseModel):
    note: str = Field(default="", max_length=500)
    continuity: Literal["none", "partial", "full"] = "full"


class IssuerCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    public_key: str = Field(min_length=32, max_length=200)   # external issuer public key
    metadata: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- capabilities / policies


class CapabilityConstraints(BaseModel):
    expires_at: str | None = None
    max_amount: str | None = None      # decimal string, e.g. "500.00"
    currency: str | None = None
    purposes: list[str] | None = None
    environments: list[str] | None = None
    requires_approval: bool = False


class IssueCapabilityRequest(BaseModel):
    subject_agent_id: str
    actions: list[str] = Field(min_length=1, max_length=50)
    resources: list[str] = Field(min_length=1, max_length=50)
    constraints: CapabilityConstraints = Field(default_factory=CapabilityConstraints)
    expires_in_seconds: int = Field(default=3600, ge=60, le=60 * 60 * 24 * 90)
    max_depth: int = Field(default=0, ge=0, le=5)

    @field_validator("actions", "resources")
    @classmethod
    def _non_empty(cls, v: list[str]) -> list[str]:
        if any(not s.strip() for s in v):
            raise ValueError("patterns must be non-empty")
        return v


class DelegateCapabilityRequest(BaseModel):
    token: str = Field(min_length=20)


class PolicyConditions(BaseModel):
    environments: list[str] | None = None
    amount_gte: str | None = None
    amount_lt: str | None = None
    trust: dict[str, float] | None = None
    purposes: list[str] | None = None
    delegation_depth_gte: int | None = None
    agent_labels: list[str] | None = None
    requires_delegation: bool | None = None


class PolicyDefinition(BaseModel):
    effect: Literal["ALLOW", "DENY", "HUMAN_APPROVAL", "REVERIFY"]
    priority: int = Field(default=100, ge=0, le=10000)
    actions: list[str] = Field(default_factory=lambda: ["*"], max_length=100)
    resources: list[str] = Field(default_factory=lambda: ["*"], max_length=100)
    agents: list[str] | None = None
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)
    reason_code: str = Field(default="POLICY_RULE", max_length=80)


class PolicyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    definition: PolicyDefinition


class PolicyVersionCreateRequest(BaseModel):
    definition: PolicyDefinition
    activate: bool = True


class SimulateRequest(BaseModel):
    agent_id: str
    action: str
    resource: str
    params: dict[str, Any] = Field(default_factory=dict)
    amount: str | None = None
    currency: str | None = None
    purpose: str | None = None
    environment: str | None = None
    capability_id: str | None = None


# --------------------------------------------------------------------------- gateway


class ExecuteRequest(BaseModel):
    agent_id: str
    key_id: str | None = None
    timestamp: str
    nonce: str = Field(min_length=8, max_length=128)
    action: str
    resource: str
    params: dict[str, Any] = Field(default_factory=dict)
    amount: str | None = None
    currency: str | None = None
    purpose: str | None = None
    environment: str | None = None
    approval_id: str | None = None
    capability_id: str | None = None
    signature: str | None = None
    agent_token: str | None = None


class ChallengeResponse(BaseModel):
    agent_id: str
    challenge_id: str
    nonce: str
    expires_at: str


class AuthenticateRequest(BaseModel):
    agent_id: str
    key_id: str
    challenge_id: str
    signature: str


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "denied"]
    reason: str = Field(default="", max_length=500)


# --------------------------------------------------------------------------- tools / federation / billing / incidents


class ToolCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9_.-]*$")
    description: str = ""
    handler_type: Literal["builtin", "http"] = "builtin"
    config: dict[str, Any] = Field(default_factory=dict)
    risk_level: Literal["low", "medium", "high"] = "medium"


class FederatedTrustRequest(BaseModel):
    issuer_id: str
    name: str
    issuer_public_key: str
    issuer_org_id: str | None = None
    purpose: Literal["agent_identity", "evidence", "delegation"] = "agent_identity"
    config: dict[str, Any] = Field(default_factory=dict)


class VerifyExternalCredentialRequest(BaseModel):
    token: str
    purpose: Literal["agent_identity", "evidence", "delegation"] = "agent_identity"


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    agent_id: str | None = None
    summary: str = ""


class IncidentUpdateRequest(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved"] | None = None
    summary: str | None = None
    timeline_entry: str | None = None


class ChangePlanRequest(BaseModel):
    plan_id: Literal[PLAN_IDS]  # type: ignore[valid-type]
