"""FastAPI application factory: public API, console API, gateway, website and dashboard."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .. import API_VERSION, SERVICE_NAME, __version__
from ..authz.capabilities import decode_token
from ..config import Settings
from ..errors import AgentPassportError, AuthenticationError, ValidationError
from ..models import (
    AuthenticateRequest,
    DelegateCapabilityRequest,
    ExecuteRequest,
    LoginRequest,
    RegisterOrgRequest,
)
from ..platform import Platform
from .console import router as console_router
from .deps import get_platform

logger = logging.getLogger("agentpassport.api")

SITE_PAGES = {
    "": "index.html", "home": "index.html", "product": "product.html", "platform": "platform.html",
    "architecture": "platform.html", "security": "security.html", "docs": "docs.html",
    "developers": "docs.html", "integrations": "integrations.html", "pricing": "pricing.html",
    "enterprise": "enterprise.html", "research": "research.html", "trust": "trust.html",
    "about": "about.html", "contact": "contact.html", "privacy": "privacy.html", "terms": "terms.html",
}

_WEB_DIR = Path(__file__).resolve().parents[3] / "web"


def _web_dir() -> Path | None:
    import os
    env = os.environ.get("AGENTPASSPORT_WEB_DIR")
    if env:
        p = Path(env)
        return p if p.is_dir() else None
    return _WEB_DIR if _WEB_DIR.is_dir() else None


def create_app(settings: Settings | None = None, platform: Platform | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    platform = platform or Platform(settings)
    app = FastAPI(
        title="AgentPassport API",
        version=__version__,
        description="Agent identity, capability authorization, runtime enforcement, evidence and trust infrastructure.",
        docs_url="/docs", redoc_url="/redoc", openapi_url="/openapi.json",
    )
    app.state.settings = settings
    app.state.platform = platform
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["authorization", "content-type"])

    # ------------------------------------------------------------------ error mapping

    @app.exception_handler(AgentPassportError)
    async def _ap_error(_: Request, exc: AgentPassportError) -> JSONResponse:
        return JSONResponse(status_code=exc.http_status,
                            content={"error": {"code": exc.code, "message": exc.message, "detail": exc.detail}})

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        errors = exc.errors()
        for e in errors:
            if "ctx" in e and isinstance(e["ctx"], dict):
                e["ctx"] = {k: str(v) for k, v in e["ctx"].items()}
        return JSONResponse(status_code=422, content={"error": {"code": "validation_error",
                                                                "message": "request validation failed",
                                                                "detail": errors}})

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error: %s", exc)
        return JSONResponse(status_code=500, content={"error": {"code": "internal_error",
                                                                "message": "internal server error"}})

    app.include_router(console_router)

    # ------------------------------------------------------------------ health and observability

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "service": SERVICE_NAME, "version": __version__}

    @app.get("/livez")
    def livez() -> dict[str, Any]:
        return {"status": "alive"}

    @app.get("/readyz")
    def readyz(p: Platform = Depends(get_platform)) -> JSONResponse:
        try:
            with p.db.read() as conn:
                conn.execute("SELECT 1").fetchone()
                migrated = conn.execute("SELECT COUNT(*) AS n FROM schema_migrations").fetchone()["n"]
            ok = migrated > 0
            return JSONResponse(status_code=200 if ok else 503,
                                content={"status": "ready" if ok else "migrations_pending", "migrations": migrated})
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(status_code=503, content={"status": "unavailable", "detail": str(exc)[:200]})

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(p: Platform = Depends(get_platform)) -> str:
        with p.db.read() as conn:
            agents = conn.execute("SELECT COUNT(*) AS n FROM agents").fetchone()["n"]
            decisions = conn.execute("SELECT COUNT(*) AS n FROM decisions").fetchone()["n"]
            receipts = conn.execute("SELECT COUNT(*) AS n FROM receipts").fetchone()["n"]
            failed = conn.execute("SELECT COUNT(*) AS n FROM receipts WHERE outcome = 'failed'").fetchone()["n"]
            evidence = conn.execute("SELECT COUNT(*) AS n FROM evidence_records").fetchone()["n"]
            orgs = conn.execute("SELECT COUNT(*) AS n FROM orgs").fetchone()["n"]
            lat = conn.execute("SELECT AVG(latency_ms) AS a FROM decisions").fetchone()["a"] or 0.0
        lines = [
            "# HELP agentpassport_agents_total Registered agents across all tenants",
            "# TYPE agentpassport_agents_total gauge",
            f"agentpassport_agents_total {agents}",
            f"agentpassport_organisations_total {orgs}",
            f"agentpassport_decisions_total {decisions}",
            f"agentpassport_receipts_total {receipts}",
            f"agentpassport_receipts_failed_total {failed}",
            f"agentpassport_evidence_records_total {evidence}",
            "# HELP agentpassport_decision_latency_ms_avg Average policy decision latency in milliseconds",
            "# TYPE agentpassport_decision_latency_ms_avg gauge",
            f"agentpassport_decision_latency_ms_avg {lat:.3f}",
            f"agentpassport_info{{version=\"{__version__}\"}} 1",
        ]
        return "\n".join(lines) + "\n"

    @app.get("/api/v1/meta")
    def meta(s: Settings = Depends(lambda: settings)) -> dict[str, Any]:
        from ..kms import get_key_provider

        return {
            "service": SERVICE_NAME, "version": __version__, "api_version": API_VERSION,
            "environment": s.env, "signup_enabled": s.signup_enabled,
            "gateway_execute_url": "/v1/gateway/execute",
            "docs_url": "/docs", "openapi_url": "/openapi.json",
            "auth": "console: Authorization: Bearer <session token | api key>; gateway: signed agent requests",
            "key_provider": get_key_provider().describe(),
        }

    # ------------------------------------------------------------------ public auth

    @app.post("/api/v1/auth/register", status_code=201)
    def register_org(body: RegisterOrgRequest, p: Platform = Depends(get_platform)) -> dict[str, Any]:
        if not settings.signup_enabled:
            raise AgentPassportError("self-service signup is disabled", code="signup_disabled", detail={})
        return p.control.register_org(body)

    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest, p: Platform = Depends(get_platform)) -> dict[str, Any]:
        return p.control.login(body.email, body.password)

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, p: Platform = Depends(get_platform)) -> dict[str, Any]:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise AuthenticationError("missing bearer token")
        p.control.logout(auth.split(" ", 1)[1].strip())
        return {"ok": True}

    # ------------------------------------------------------------------ gateway (agent-facing, signed)

    @app.post("/v1/gateway/execute")
    def gateway_execute(body: ExecuteRequest, p: Platform = Depends(get_platform)) -> JSONResponse:
        status, payload = p.gateway.execute(body)
        return JSONResponse(status_code=status, content=payload)

    @app.post("/v1/gateway/challenge")
    def gateway_challenge(body: dict[str, Any], p: Platform = Depends(get_platform)) -> dict[str, Any]:
        agent_id = str(body.get("agent_id", ""))
        if not agent_id:
            raise ValidationError("agent_id is required")
        return p.gateway.create_challenge(agent_id)

    @app.post("/v1/gateway/authenticate")
    def gateway_authenticate(body: AuthenticateRequest, p: Platform = Depends(get_platform)) -> dict[str, Any]:
        return p.gateway.authenticate(body)

    @app.post("/v1/gateway/delegate", status_code=201)
    def gateway_delegate(body: DelegateCapabilityRequest, p: Platform = Depends(get_platform)) -> dict[str, Any]:
        try:
            payload, _sig = decode_token(body.token)
        except ValidationError as exc:
            raise ValidationError("token is malformed", code="CAPABILITY_MALFORMED") from exc
        org_id = payload.get("org_id")
        if not org_id:
            raise ValidationError("token has no organisation", code="CAPABILITY_MALFORMED")
        return p.capabilities.submit_delegation(org_id, body.token, submitted_by=f"agent:{payload.get('issuer_id')}")

    @app.post("/v1/gateway/receipts/verify")
    def verify_receipt_public(body: dict[str, Any], p: Platform = Depends(get_platform)) -> dict[str, Any]:
        receipt = body.get("receipt")
        if not isinstance(receipt, dict):
            raise ValidationError("body.receipt must be an object")
        return p.gateway.verify_receipt_payload(receipt)

    # ------------------------------------------------------------------ website and dashboard

    web = _web_dir()

    @app.get("/app", response_class=HTMLResponse)
    @app.get("/app/{path:path}", response_class=HTMLResponse)
    def dashboard(path: str = "") -> HTMLResponse:
        if not web:
            return HTMLResponse("<h1>AgentPassport</h1><p>Dashboard assets not found.</p>", status_code=200)
        index = web / "app" / "index.html"
        if not index.exists():
            return HTMLResponse("<h1>AgentPassport</h1><p>Dashboard not built.</p>", status_code=200)
        return HTMLResponse(index.read_text(encoding="utf-8"))

    @app.get("/{page}", response_class=HTMLResponse)
    def website(page: str) -> HTMLResponse:
        if not web:
            return HTMLResponse("<h1>AgentPassport</h1><p>Website assets not found.</p>", status_code=200)
        fname = SITE_PAGES.get(page.lower())
        if not fname:
            return HTMLResponse((web / "site" / "404.html").read_text(encoding="utf-8"), status_code=404)
        target = web / "site" / fname
        if not target.exists():
            return HTMLResponse("<h1>AgentPassport</h1><p>Page not found.</p>", status_code=404)
        return HTMLResponse(target.read_text(encoding="utf-8"))

    @app.get("/", response_class=HTMLResponse)
    def root_page() -> HTMLResponse:
        return website("home")

    if web and (web / "static").is_dir():
        app.mount("/static", StaticFiles(directory=str(web / "static")), name="static")

    return app


def run(host: str | None = None, port: int | None = None) -> None:  # pragma: no cover - operational entrypoint
    import uvicorn

    settings = Settings.from_env()
    app = create_app(settings)
    uvicorn.run(app, host=host or settings.host, port=port or settings.port, log_level="info")
