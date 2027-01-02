"""Authenticated console API (/api/v1). Every route is tenant-scoped by the caller's org."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request

from ..control import AuthContext
from ..db import iso, j, pj, utcnow
from ..errors import AuthenticationError, NotFoundError, ValidationError
from ..ids import new_id
from ..models import (
    ApiKeyCreateRequest,
    ChangePlanRequest,
    FederatedTrustRequest,
    IncidentCreateRequest,
    IncidentUpdateRequest,
    InviteUserRequest,
    IssueCapabilityRequest,
    IssuerCreateRequest,
    OrgUpdateRequest,
    PolicyCreateRequest,
    PolicyVersionCreateRequest,
    RegisterAgentRequest,
    ReverifyAgentRequest,
    RevokeAgentRequest,
    RotateKeyRequest,
    SimulateRequest,
    ToolCreateRequest,
    UpdateAgentRequest,
    UpdateMemberRequest,
    VerifyExternalCredentialRequest,
)
from ..platform import Platform
from .deps import get_ctx, get_platform, require

router = APIRouter(prefix="/api/v1")


# --------------------------------------------------------------------------- meta / org


@router.get("/auth/me")
def me(ctx: AuthContext = Depends(get_ctx), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    org = p.control.get_org(ctx.org_id)
    memberships = []
    if ctx.user_id:
        with p.db.read() as conn:
            rows = conn.execute(
                "SELECT m.org_id, m.role, o.name FROM memberships m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = ?",
                (ctx.user_id,),
            ).fetchall()
        memberships = [{"org_id": r["org_id"], "name": r["name"], "role": r["role"]} for r in rows]
    return {
        "actor": {"type": ctx.actor_type, "id": ctx.actor_id, "email": ctx.email, "name": ctx.name},
        "role": ctx.role, "org": org, "memberships": memberships, "current_org_id": ctx.org_id,
    }


@router.post("/auth/switch-org")
def switch_org(body: dict, request: Request, p: Platform = Depends(get_platform)) -> dict[str, Any]:
    from fastapi import Request  # noqa: F401
    org_id = str(body.get("org_id") or "")
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise AuthenticationError("missing bearer token")
    token = auth.split(" ", 1)[1].strip()
    info = p.control.switch_org(token, org_id)
    return {"org_id": info.org_id, "role": info.role, "org": p.control.get_org(info.org_id)}
 
 
@router.post("/org/delete")
def delete_org(body: dict, ctx: AuthContext = Depends(require("org:delete")),
               p: Platform = Depends(get_platform)) -> dict[str, Any]:
    confirm = str(body.get("confirm_name") or "")
    return p.control.delete_org(ctx.org_id, confirm, ctx)


@router.get("/org/oidc")
def get_oidc(ctx: AuthContext = Depends(require("sso:manage")), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return {"config": p.control.get_oidc_config(ctx.org_id)}


@router.post("/org/oidc")
def configure_oidc(body: dict, ctx: AuthContext = Depends(require("sso:manage")),
                   p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.configure_oidc(
        ctx.org_id, str(body.get("issuer_url", "")), str(body.get("client_id", "")),
        str(body.get("client_secret", "")), str(body.get("redirect_uri", "")), ctx,
    )


@router.post("/auth/oidc/callback")
def oidc_callback(body: dict, p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.oidc_callback(
        str(body.get("org_id", "")), str(body.get("email", "")), str(body.get("name", "")), str(body.get("sub", "")),
    )


@router.get("/auth/mfa/status")
def mfa_status(ctx: AuthContext = Depends(get_ctx), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return {"user_id": ctx.user_id, "mfa_pending": ctx.mfa_pending}


@router.post("/auth/mfa/setup")
def mfa_setup(ctx: AuthContext = Depends(get_ctx), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.setup_mfa(ctx)


@router.post("/auth/mfa/verify")
def mfa_verify(body: dict, request: Request, ctx: AuthContext = Depends(get_ctx),
               p: Platform = Depends(get_platform)) -> dict[str, Any]:
    result = p.control.verify_mfa(ctx, str(body.get("code", "")))
    auth = request.headers.get("authorization", "")
    token = auth.split(" ", 1)[1].strip()
    p.control.mark_session_mfa(token)
    return result


@router.post("/auth/mfa/disable")
def mfa_disable(ctx: AuthContext = Depends(get_ctx), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.disable_mfa(ctx)


@router.post("/scim/tokens", status_code=201)
def create_scim_token(body: dict, ctx: AuthContext = Depends(require("scim:manage")),
                      p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.create_scim_token(ctx.org_id, str(body.get("name", "default")), ctx)


@router.post("/org/retention/run")
def run_retention(ctx: AuthContext = Depends(require("retention:manage")),
                  p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.run_retention_sweep(ctx.org_id)


@router.get("/scim/v2/Users")
def scim_list_users(request: Request, p: Platform = Depends(get_platform)) -> dict[str, Any]:
    org_id = p.control.resolve_scim_token(request.headers.get("authorization", "").removeprefix("Bearer ").strip())
    return p.control.scim_list_users(org_id)


@router.post("/scim/v2/Users", status_code=201)
def scim_create_user(body: dict, request: Request, p: Platform = Depends(get_platform)) -> dict[str, Any]:
    org_id = p.control.resolve_scim_token(request.headers.get("authorization", "").removeprefix("Bearer ").strip())
    return p.control.scim_provision_user(org_id, body)


@router.delete("/scim/v2/Users/{user_id}")
def scim_delete_user(user_id: str, request: Request, p: Platform = Depends(get_platform)) -> dict[str, Any]:
    org_id = p.control.resolve_scim_token(request.headers.get("authorization", "").removeprefix("Bearer ").strip())
    with p.db.transaction() as conn:
        conn.execute("DELETE FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id))
    return {"deleted": True}


@router.get("/org")
def get_org(ctx: AuthContext = Depends(require("org:read")), p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.get_org(ctx.org_id)


@router.patch("/org")
def update_org(body: OrgUpdateRequest, ctx: AuthContext = Depends(require("org:update")),
               p: Platform = Depends(get_platform)) -> dict[str, Any]:
    return p.control.update_org(ctx.org_id, name=body.name, settings=body.settings, ctx=ctx)


# --------------------------------------------------------------------------- members and keys


@router.get("/users")
def list_users(ctx: AuthContext = Depends(require("users:read")), p: Platform = Depends(get_platform)):
    return {"users": p.control.list_members(ctx.org_id)}


@router.post("/users", status_code=201)
def add_user(body: InviteUserRequest, ctx: AuthContext = Depends(require("users:manage")),
             p: Platform = Depends(get_platform)):
    with p.db.transaction() as conn:
        p.billing.enforce_member_quota(conn, ctx.org_id)
    return p.control.add_member(ctx.org_id, body, ctx)


@router.patch("/users/{user_id}")
def update_user(user_id: str, body: UpdateMemberRequest, ctx: AuthContext = Depends(require("users:manage")),
                p: Platform = Depends(get_platform)):
    return p.control.update_member_role(ctx.org_id, user_id, body.role, ctx)


@router.delete("/users/{user_id}")
def remove_user(user_id: str, ctx: AuthContext = Depends(require("users:manage")),
                p: Platform = Depends(get_platform)):
    p.control.remove_member(ctx.org_id, user_id, ctx)
    return {"deleted": True}


@router.get("/api-keys")
def list_api_keys(ctx: AuthContext = Depends(require("apikeys:read")), p: Platform = Depends(get_platform)):
    return {"api_keys": p.control.list_api_keys(ctx.org_id)}


@router.post("/api-keys", status_code=201)
def create_api_key(body: ApiKeyCreateRequest, ctx: AuthContext = Depends(require("apikeys:manage")),
                   p: Platform = Depends(get_platform)):
    return p.control.create_api_key(ctx.org_id, body, ctx)


@router.delete("/api-keys/{key_id}")
def revoke_api_key(key_id: str, ctx: AuthContext = Depends(require("apikeys:manage")),
                   p: Platform = Depends(get_platform)):
    p.control.revoke_api_key(ctx.org_id, key_id, ctx)
    return {"revoked": True}


# --------------------------------------------------------------------------- issuers / federation


@router.get("/issuers")
def list_issuers(ctx: AuthContext = Depends(require("issuers:read")), p: Platform = Depends(get_platform)):
    return {"issuers": p.control.list_issuers(ctx.org_id)}


@router.post("/issuers", status_code=201)
def create_issuer(body: IssuerCreateRequest, ctx: AuthContext = Depends(require("issuers:manage")),
                  p: Platform = Depends(get_platform)):
    return p.control.create_external_issuer(ctx.org_id, body, ctx)


@router.post("/issuers/{issuer_id}/revoke")
def revoke_issuer(issuer_id: str, ctx: AuthContext = Depends(require("issuers:manage")),
                  p: Platform = Depends(get_platform)):
    return p.control.revoke_issuer(ctx.org_id, issuer_id, ctx)


@router.get("/federation")
def list_federation(ctx: AuthContext = Depends(require("federation:read")), p: Platform = Depends(get_platform)):
    return {"trust": p.federation.list_trust(ctx.org_id), "issuer_reputation": p.federation.issuer_reputation(ctx.org_id)}


@router.post("/federation/trust", status_code=201)
def add_federation_trust(body: FederatedTrustRequest, ctx: AuthContext = Depends(require("federation:manage")),
                         p: Platform = Depends(get_platform)):
    return p.federation.add_trust(ctx.org_id, body, actor=ctx)


@router.post("/federation/trust/{trust_id}/revoke")
def revoke_federation_trust(trust_id: str, ctx: AuthContext = Depends(require("federation:manage")),
                            p: Platform = Depends(get_platform)):
    return p.federation.revoke_trust(ctx.org_id, trust_id, actor=ctx)


@router.post("/federation/verify-credential")
def verify_external_credential(body: VerifyExternalCredentialRequest,
                               ctx: AuthContext = Depends(require("federation:read")),
                               p: Platform = Depends(get_platform)):
    return p.federation.verify_external_credential(ctx.org_id, body.token, body.purpose,
                                                   actor=(ctx.actor_type, ctx.actor_id))


# --------------------------------------------------------------------------- agents


@router.get("/agents")
def list_agents(status: str | None = None, ctx: AuthContext = Depends(require("agents:read")),
                p: Platform = Depends(get_platform)):
    return {"agents": p.identity.list_agents(ctx.org_id, status=status)}


@router.post("/agents", status_code=201)
def register_agent(body: RegisterAgentRequest, ctx: AuthContext = Depends(require("agents:manage")),
                   p: Platform = Depends(get_platform)):
    return p.identity.register_agent(ctx.org_id, body, actor=ctx.actor_ref)


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, ctx: AuthContext = Depends(require("agents:read")),
              p: Platform = Depends(get_platform)):
    return p.identity.get_agent(ctx.org_id, agent_id)


@router.patch("/agents/{agent_id}")
def update_agent(agent_id: str, body: UpdateAgentRequest, ctx: AuthContext = Depends(require("agents:manage")),
                 p: Platform = Depends(get_platform)):
    return p.identity.update_agent(ctx.org_id, agent_id, body, actor=ctx.actor_ref)


@router.post("/agents/{agent_id}/activate")
def activate_agent(agent_id: str, ctx: AuthContext = Depends(require("agents:manage")),
                   p: Platform = Depends(get_platform)):
    return p.identity.activate(ctx.org_id, agent_id, actor=ctx.actor_ref)


@router.post("/agents/{agent_id}/suspend")
def suspend_agent(agent_id: str, body: RevokeAgentRequest | None = None,
                  ctx: AuthContext = Depends(require("agents:manage")), p: Platform = Depends(get_platform)):
    return p.identity.suspend(ctx.org_id, agent_id, actor=ctx.actor_ref, reason=(body.reason if body else ""))


@router.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, body: RevokeAgentRequest | None = None,
                 ctx: AuthContext = Depends(require("agents:manage")), p: Platform = Depends(get_platform)):
    return p.identity.revoke(ctx.org_id, agent_id, actor=ctx.actor_ref, reason=(body.reason if body else ""))


@router.post("/agents/{agent_id}/archive")
def archive_agent(agent_id: str, ctx: AuthContext = Depends(require("agents:manage")),
                  p: Platform = Depends(get_platform)):
    return p.identity.archive(ctx.org_id, agent_id, actor=ctx.actor_ref)


@router.post("/agents/{agent_id}/rotate-key")
def rotate_key(agent_id: str, body: RotateKeyRequest | None = None,
               ctx: AuthContext = Depends(require("agents:manage")), p: Platform = Depends(get_platform)):
    return p.identity.rotate_key(ctx.org_id, agent_id, actor=ctx.actor_ref, public_key=body.public_key if body else None)


@router.post("/agents/{agent_id}/reverify")
def reverify_agent(agent_id: str, body: ReverifyAgentRequest | None = None,
                   ctx: AuthContext = Depends(require("agents:manage")), p: Platform = Depends(get_platform)):
    body = body or ReverifyAgentRequest()
    result = p.trust.reverify(ctx.org_id, agent_id, actor=ctx.actor_ref, note=body.note, continuity=body.continuity)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "agent.reverify", "agent", agent_id,
                        {"continuity": body.continuity, "note": body.note})
    return result


@router.get("/agents/{agent_id}/trust")
def agent_trust(agent_id: str, action: str | None = None, ctx: AuthContext = Depends(require("agents:read")),
                p: Platform = Depends(get_platform)):
    return p.trust.snapshot(ctx.org_id, agent_id, action=action, persist=True)


@router.get("/agents/{agent_id}/epochs")
def agent_epochs(agent_id: str, ctx: AuthContext = Depends(require("agents:read")),
                 p: Platform = Depends(get_platform)):
    p.identity.get_agent(ctx.org_id, agent_id)
    return {"epochs": p.trust.list_epochs(ctx.org_id, agent_id)}


@router.get("/agents/{agent_id}/events")
def agent_events(agent_id: str, limit: int = Query(default=100, le=500),
                 ctx: AuthContext = Depends(require("agents:read")), p: Platform = Depends(get_platform)):
    return {"events": p.identity.events(ctx.org_id, agent_id, limit=limit)}


@router.get("/agents/{agent_id}/trust-history")
def agent_trust_history(agent_id: str, limit: int = Query(default=100, le=500),
                        ctx: AuthContext = Depends(require("agents:read")), p: Platform = Depends(get_platform)):
    p.identity.get_agent(ctx.org_id, agent_id)
    return {"history": p.trust.history(ctx.org_id, agent_id, limit=limit)}


@router.get("/agents/{agent_id}/export")
def export_agent(agent_id: str, ctx: AuthContext = Depends(require("evidence:export")),
                 p: Platform = Depends(get_platform)):
    return p.identity.export_identity(ctx.org_id, agent_id)


# --------------------------------------------------------------------------- capabilities


@router.get("/capabilities")
def list_capabilities(subject_agent_id: str | None = None, ctx: AuthContext = Depends(require("capabilities:read")),
                      p: Platform = Depends(get_platform)):
    return {"capabilities": p.capabilities.list(ctx.org_id, subject_agent_id=subject_agent_id)}


@router.post("/capabilities", status_code=201)
def issue_capability(body: IssueCapabilityRequest, ctx: AuthContext = Depends(require("capabilities:manage")),
                     p: Platform = Depends(get_platform)):
    return p.capabilities.issue_root(
        ctx.org_id, body.subject_agent_id, body.actions, body.resources,
        body.constraints.model_dump(), body.expires_in_seconds, body.max_depth, created_by=ctx.actor_ref,
    )


@router.get("/capabilities/{capability_id}")
def get_capability(capability_id: str, ctx: AuthContext = Depends(require("capabilities:read")),
                   p: Platform = Depends(get_platform)):
    cap = p.capabilities.get(ctx.org_id, capability_id)
    if not cap:
        raise NotFoundError("capability not found")
    return cap


@router.post("/capabilities/{capability_id}/revoke")
def revoke_capability(capability_id: str, body: RevokeAgentRequest | None = None,
                      ctx: AuthContext = Depends(require("capabilities:manage")), p: Platform = Depends(get_platform)):
    try:
        result = p.capabilities.revoke(ctx.org_id, capability_id, reason=(body.reason if body else ""), actor=ctx.actor_ref)
    except ValidationError as exc:
        raise NotFoundError("capability not found") from exc
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "capability.revoke", "capability", capability_id,
                        {"reason": body.reason if body else ""})
    return result


# --------------------------------------------------------------------------- policies


@router.get("/policies")
def list_policies(ctx: AuthContext = Depends(require("policies:read")), p: Platform = Depends(get_platform)):
    return {"policies": p.policies.list(ctx.org_id)}


@router.post("/policies", status_code=201)
def create_policy(body: PolicyCreateRequest, ctx: AuthContext = Depends(require("policies:manage")),
                  p: Platform = Depends(get_platform)):
    with p.db.transaction() as conn:
        p.billing.enforce_policy_quota(conn, ctx.org_id)
    result = p.policies.create(ctx.org_id, body.name, body.definition.model_dump(), actor=ctx.actor_ref)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "policy.create", "policy", result["id"], {"name": body.name})
    return result


@router.post("/policies/simulate")
def simulate_policy(body: SimulateRequest, ctx: AuthContext = Depends(require("policies:simulate")),
                    p: Platform = Depends(get_platform)):
    agent = p.identity.get_agent(ctx.org_id, body.agent_id)
    context = {"amount": body.amount, "currency": body.currency, "purpose": body.purpose, "environment": body.environment}
    authority = None
    precheck = None
    if body.capability_id:
        res = p.capabilities.verify_chain(ctx.org_id, capability_id=body.capability_id, action=body.action,
                                          resource=body.resource, context=context)
        if res.valid:
            authority = res.to_dict()
        else:
            precheck = {"code": res.reason_code, "detail": res.detail}
    else:
        caps = p.capabilities.capabilities_for_agent(ctx.org_id, body.agent_id)
        checks = []
        for cap in caps:
            r = p.capabilities.verify_chain(ctx.org_id, capability_id=cap["id"], action=body.action,
                                            resource=body.resource, context=context)
            checks.append({"capability_id": cap["id"], "valid": r.valid, "reason_code": r.reason_code,
                           "detail": r.detail, "delegation_depth": cap["delegation_depth"],
                           "actions": cap["actions"], "resources": cap["resources"]})
        passing = [c for c in checks if c["valid"]]
        if passing:
            cap_id = passing[0]["capability_id"]
            r = p.capabilities.verify_chain(ctx.org_id, capability_id=cap_id, action=body.action,
                                            resource=body.resource, context=context)
            authority = r.to_dict()
        else:
            # Propagate the most informative per-capability failure reason.
            first = checks[0] if checks else None
            if first and first["reason_code"]:
                precheck = {"code": first["reason_code"], "detail": first["detail"]}
            else:
                precheck = {"code": "CAPABILITY_NOT_FOUND",
                            "detail": "no active capability permits this action/resource/constraints"}
    decision = p.engine.evaluate(ctx.org_id, body.agent_id, body.action, body.resource, context,
                                 authority=authority, precheck_failure=precheck, simulate=True)
    return {
        "simulated": True, "executed": False, "agent": {"id": agent["id"], "name": agent["name"], "status": agent["status"]},
        "decision": decision,
        "note": "Simulation never executes the protected tool and is not recorded as a real decision.",
    }


@router.get("/policies/{policy_id}")
def get_policy(policy_id: str, ctx: AuthContext = Depends(require("policies:read")),
               p: Platform = Depends(get_platform)):
    return p.policies.get(ctx.org_id, policy_id)


@router.post("/policies/{policy_id}/versions")
def add_policy_version(policy_id: str, body: PolicyVersionCreateRequest,
                       ctx: AuthContext = Depends(require("policies:manage")), p: Platform = Depends(get_platform)):
    result = p.policies.add_version(ctx.org_id, policy_id, body.definition.model_dump(), actor=ctx.actor_ref,
                                    activate=body.activate)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "policy.new_version", "policy", policy_id,
                        {"activate": body.activate, "effect": body.definition.effect})
    return result


@router.post("/policies/{policy_id}/activate/{version}")
def activate_policy_version(policy_id: str, version: int,
                            ctx: AuthContext = Depends(require("policies:manage")),
                            p: Platform = Depends(get_platform)):
    result = p.policies.activate_version(ctx.org_id, policy_id, version, actor=ctx.actor_ref)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "policy.activate_version", "policy", policy_id, {"version": version})
    return result


@router.post("/policies/{policy_id}/disable")
def disable_policy(policy_id: str, ctx: AuthContext = Depends(require("policies:manage")),
                   p: Platform = Depends(get_platform)):
    result = p.policies.disable(ctx.org_id, policy_id, actor=ctx.actor_ref)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "policy.disable", "policy", policy_id, {})
    return result


# --------------------------------------------------------------------------- decisions / approvals


@router.get("/decisions")
def list_decisions(limit: int = Query(default=100, le=500), decision: str | None = None,
                   agent_id: str | None = None, before: str | None = None,
                   ctx: AuthContext = Depends(require("decisions:read")), p: Platform = Depends(get_platform)):
    return {"decisions": p.engine.list(ctx.org_id, limit=limit, decision=decision, agent_id=agent_id, before=before)}


@router.get("/decisions/{decision_id}")
def get_decision(decision_id: str, ctx: AuthContext = Depends(require("decisions:read")),
                 p: Platform = Depends(get_platform)):
    d = p.engine.get(ctx.org_id, decision_id)
    if not d:
        raise NotFoundError("decision not found")
    return d


@router.get("/approvals")
def list_approvals(status: str | None = None, ctx: AuthContext = Depends(require("approvals:read")),
                   p: Platform = Depends(get_platform)):
    return {"approvals": p.gateway.list_approvals(ctx.org_id, status=status)}


@router.get("/approvals/{approval_id}")
def get_approval(approval_id: str, ctx: AuthContext = Depends(require("approvals:read")),
                 p: Platform = Depends(get_platform)):
    a = p.gateway.get_approval(ctx.org_id, approval_id)
    if not a:
        raise NotFoundError("approval not found")
    return a


@router.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, body: dict, ctx: AuthContext = Depends(require("approvals:decide")),
                    p: Platform = Depends(get_platform)):
    decision = body.get("decision")
    if decision not in ("approved", "denied"):
        raise ValidationError("decision must be 'approved' or 'denied'")
    return p.gateway.decide_approval(ctx.org_id, approval_id, decision, str(body.get("reason", ""))[:500], ctx)


# --------------------------------------------------------------------------- evidence / receipts / trust


@router.get("/evidence")
def list_evidence(limit: int = Query(default=100, le=1000), before_seq: int | None = None,
                  type: str | None = None, subject: str | None = None, evidence_class: str | None = None,
                  ctx: AuthContext = Depends(require("evidence:read")), p: Platform = Depends(get_platform)):
    return {"records": p.ledger.list(ctx.org_id, limit=limit, before_seq=before_seq, rtype=type,
                                     subject=subject, evidence_class=evidence_class)}


@router.get("/evidence/verify")
def verify_evidence(ctx: AuthContext = Depends(require("evidence:read")), p: Platform = Depends(get_platform)):
    return p.ledger.verify_chain(ctx.org_id, deep=True)


@router.get("/evidence/export")
def export_evidence(ctx: AuthContext = Depends(require("evidence:export")), p: Platform = Depends(get_platform)):
    bundle = p.ledger.export(ctx.org_id)
    with p.db.transaction() as conn:
        p.control.audit(conn, ctx.org_id, ctx, "evidence.export", "org", ctx.org_id,
                        {"records": len(bundle["records"])})
    return bundle


@router.get("/evidence/{record_id}")
def get_evidence(record_id: str, ctx: AuthContext = Depends(require("evidence:read")),
                 p: Platform = Depends(get_platform)):
    rec = p.ledger.get(ctx.org_id, record_id)
    if not rec:
        raise NotFoundError("evidence record not found")
    return rec


@router.get("/receipts")
def list_receipts(limit: int = Query(default=100, le=500), ctx: AuthContext = Depends(require("decisions:read")),
                  p: Platform = Depends(get_platform)):
    return {"receipts": p.gateway.list_receipts(ctx.org_id, limit=limit)}


@router.get("/receipts/{receipt_id}/verify")
def verify_receipt(receipt_id: str, ctx: AuthContext = Depends(require("decisions:read")),
                   p: Platform = Depends(get_platform)):
    return p.gateway.verify_receipt(ctx.org_id, receipt_id)


@router.get("/trust/calibration")
def trust_calibration(ctx: AuthContext = Depends(require("dashboard:read")), p: Platform = Depends(get_platform)):
    return p.trust.calibration(ctx.org_id)


# --------------------------------------------------------------------------- tools


@router.get("/tools")
def list_tools(ctx: AuthContext = Depends(require("tools:read")), p: Platform = Depends(get_platform)):
    return {"tools": p.tools.list(ctx.org_id)}


@router.post("/tools", status_code=201)
def create_tool(body: ToolCreateRequest, ctx: AuthContext = Depends(require("tools:manage")),
                p: Platform = Depends(get_platform)):
    return p.tools.register(ctx.org_id, body, actor=ctx)


# --------------------------------------------------------------------------- incidents


@router.get("/incidents")
def list_incidents(ctx: AuthContext = Depends(require("incidents:read")), p: Platform = Depends(get_platform)):
    with p.db.read() as conn:
        rows = conn.execute("SELECT * FROM incidents WHERE org_id = ? ORDER BY created_at DESC LIMIT 200",
                            (ctx.org_id,)).fetchall()
    return {"incidents": [_incident_view(r) for r in rows]}


def _incident_view(r) -> dict[str, Any]:
    return {"id": r["id"], "title": r["title"], "severity": r["severity"], "status": r["status"],
            "agent_id": r["agent_id"], "summary": r["summary"], "timeline": pj(r["timeline"], []),
            "created_at": r["created_at"], "updated_at": r["updated_at"]}


@router.post("/incidents", status_code=201)
def create_incident(body: IncidentCreateRequest, ctx: AuthContext = Depends(require("incidents:manage")),
                    p: Platform = Depends(get_platform)):
    now = iso()
    incident_id = new_id("inc")
    with p.db.transaction() as conn:
        conn.execute(
            "INSERT INTO incidents(id, org_id, title, severity, status, agent_id, summary, timeline, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (incident_id, ctx.org_id, body.title, body.severity, "open", body.agent_id, body.summary,
             j([{"at": now, "entry": "Incident opened", "by": ctx.actor_id}]), now, now),
        )
        p.ledger.append(conn, ctx.org_id, "incident.opened",
                        {"incident_id": incident_id, "title": body.title, "severity": body.severity,
                         "agent_id": body.agent_id}, actor=ctx.actor_ref, subject=body.agent_id or "")
        p.control.audit(conn, ctx.org_id, ctx, "incident.create", "incident", incident_id, {"title": body.title})
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return _incident_view(row)


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, ctx: AuthContext = Depends(require("incidents:read")),
                 p: Platform = Depends(get_platform)):
    with p.db.read() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ? AND org_id = ?", (incident_id, ctx.org_id)).fetchone()
    if not row:
        raise NotFoundError("incident not found")
    return _incident_view(row)


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, body: IncidentUpdateRequest,
                    ctx: AuthContext = Depends(require("incidents:manage")), p: Platform = Depends(get_platform)):
    now = iso()
    with p.db.transaction() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ? AND org_id = ?", (incident_id, ctx.org_id)).fetchone()
        if not row:
            raise NotFoundError("incident not found")
        timeline = pj(row["timeline"], [])
        if body.timeline_entry:
            timeline.append({"at": now, "entry": body.timeline_entry[:500], "by": ctx.actor_id})
        conn.execute(
            "UPDATE incidents SET status = ?, summary = ?, timeline = ?, updated_at = ? WHERE id = ? AND org_id = ?",
            (body.status or row["status"], body.summary if body.summary is not None else row["summary"],
             j(timeline), now, incident_id, ctx.org_id),
        )
        p.control.audit(conn, ctx.org_id, ctx, "incident.update", "incident", incident_id,
                        {"status": body.status, "timeline_entry": bool(body.timeline_entry)})
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return _incident_view(row)


# --------------------------------------------------------------------------- billing / audit / dashboard


@router.get("/billing")
def billing_summary(ctx: AuthContext = Depends(require("billing:read")), p: Platform = Depends(get_platform)):
    return p.billing.summary(ctx.org_id)


@router.post("/billing/plan")
def change_plan(body: ChangePlanRequest, ctx: AuthContext = Depends(require("org:billing")),
                p: Platform = Depends(get_platform)):
    return p.billing.change_plan(ctx.org_id, body.plan_id, actor=(ctx.actor_type, ctx.actor_id))


@router.get("/billing/invoices")
def billing_invoices(ctx: AuthContext = Depends(require("billing:read")), p: Platform = Depends(get_platform)):
    return {"invoices": p.billing.list_invoices(ctx.org_id)}


@router.get("/audit")
def audit_log(limit: int = Query(default=200, le=1000), ctx: AuthContext = Depends(require("audit:read")),
              p: Platform = Depends(get_platform)):
    return {"entries": p.control.read_audit(ctx.org_id, limit=limit)}


@router.get("/dashboard/summary")
def dashboard_summary(ctx: AuthContext = Depends(require("dashboard:read")), p: Platform = Depends(get_platform)):
    org_id = ctx.org_id
    since = iso(_shift(utcnow(), -24 * 3600))
    with p.db.read() as conn:
        counts = {
            "agents_total": conn.execute("SELECT COUNT(*) AS n FROM agents WHERE org_id = ?", (org_id,)).fetchone()["n"],
            "agents_active": conn.execute("SELECT COUNT(*) AS n FROM agents WHERE org_id = ? AND status = 'ACTIVE'", (org_id,)).fetchone()["n"],
            "agents_revoked": conn.execute("SELECT COUNT(*) AS n FROM agents WHERE org_id = ? AND status IN ('REVOKED','ARCHIVED')", (org_id,)).fetchone()["n"],
            "pending_approvals": conn.execute("SELECT COUNT(*) AS n FROM approvals WHERE org_id = ? AND status = 'pending'", (org_id,)).fetchone()["n"],
            "active_policies": conn.execute("SELECT COUNT(*) AS n FROM policy_sets WHERE org_id = ? AND active_version > 0", (org_id,)).fetchone()["n"],
            "evidence_records": conn.execute("SELECT COUNT(*) AS n FROM evidence_records WHERE org_id = ?", (org_id,)).fetchone()["n"],
            "decisions_24h": conn.execute("SELECT COUNT(*) AS n FROM decisions WHERE org_id = ? AND created_at >= ?", (org_id, since)).fetchone()["n"],
            "executions_24h": conn.execute("SELECT COUNT(*) AS n FROM receipts WHERE org_id = ? AND issued_at >= ?", (org_id, since)).fetchone()["n"],
            "executions_failed_24h": conn.execute("SELECT COUNT(*) AS n FROM receipts WHERE org_id = ? AND issued_at >= ? AND outcome = 'failed'", (org_id, since)).fetchone()["n"],
            "open_incidents": conn.execute("SELECT COUNT(*) AS n FROM incidents WHERE org_id = ? AND status IN ('open','investigating')", (org_id,)).fetchone()["n"],
            "capabilities_active": conn.execute("SELECT COUNT(*) AS n FROM capabilities WHERE org_id = ? AND status = 'active'", (org_id,)).fetchone()["n"],
        }
        breakdown_rows = conn.execute(
            "SELECT decision, COUNT(*) AS n FROM decisions WHERE org_id = ? AND created_at >= ? GROUP BY decision",
            (org_id, since),
        ).fetchall()
        recent_dec = conn.execute(
            "SELECT id, agent_id, action, resource, decision, reason_codes, enforcement_status, created_at FROM decisions "
            "WHERE org_id = ? ORDER BY created_at DESC LIMIT 12", (org_id,),
        ).fetchall()
        recent_ev = conn.execute(
            "SELECT record_id, seq, type, evidence_class, subject, occurred_at, record_hash FROM evidence_records "
            "WHERE org_id = ? ORDER BY seq DESC LIMIT 12", (org_id,),
        ).fetchall()
        pending = conn.execute(
            "SELECT * FROM approvals WHERE org_id = ? AND status = 'pending' ORDER BY requested_at DESC LIMIT 5", (org_id,)
        ).fetchall()
        agent_rows = conn.execute(
            "SELECT id FROM agents WHERE org_id = ? ORDER BY updated_at DESC LIMIT 50", (org_id,)
        ).fetchall()
    agent_cards = []
    for r in agent_rows:
        try:
            a = p.identity.get_agent(org_id, r["id"])
            snap = p.trust.snapshot(org_id, r["id"], persist=False)
            agent_cards.append({
                "id": a["id"], "name": a["name"], "status": a["status"], "model": a["model"],
                "framework": a["framework"], "created_at": a["created_at"],
                "trust_overall": snap["overall"], "epoch": a["epoch"], "active_capabilities": a["active_capabilities"],
            })
        except Exception:  # noqa: BLE001
            continue
    chain = p.ledger.verify_chain(org_id, deep=False)
    return {
        "org": {"id": org_id, "name": ctx.org_name},
        "counts": counts,
        "decisions_24h": {r["decision"]: r["n"] for r in breakdown_rows},
        "recent_decisions": [
            {"id": d["id"], "agent_id": d["agent_id"], "action": d["action"], "resource": d["resource"],
             "decision": d["decision"], "reason_codes": pj(d["reason_codes"], []),
             "enforcement_status": d["enforcement_status"], "created_at": d["created_at"]}
            for d in recent_dec
        ],
        "recent_evidence": [
            {"record_id": e["record_id"], "seq": e["seq"], "type": e["type"], "evidence_class": e["evidence_class"],
             "subject": e["subject"], "occurred_at": e["occurred_at"], "record_hash": e["record_hash"]}
            for e in recent_ev
        ],
        "pending_approvals": [p.gateway._approval_view(a) for a in pending],
        "agents": agent_cards,
        "ledger": {"valid": chain["valid"], "records": chain["records"], "head": chain.get("head")},
        "calibration": p.trust.calibration(org_id),
    }


def _shift(dt, seconds: int):
    from datetime import timedelta
    return dt + timedelta(seconds=seconds)
