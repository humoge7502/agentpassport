"""FastAPI dependencies: platform access and authenticated console context."""

from __future__ import annotations

from fastapi import Depends, Request

from ..control import AuthContext, require_permission
from ..errors import AuthenticationError
from ..platform import Platform


def get_platform(request: Request) -> Platform:
    return request.app.state.platform


def get_ctx(request: Request, p: Platform = Depends(get_platform)) -> AuthContext:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise AuthenticationError("missing bearer token")
    token = auth.split(" ", 1)[1].strip()
    if not token:
        raise AuthenticationError("empty bearer token")
    if token.startswith("ap_"):
        ctx = p.control.resolve_api_key(token)
    else:
        ctx = p.control.resolve_session(token)
        if ctx.mfa_pending and not request.url.path.endswith("/auth/mfa/verify"):
            raise AuthenticationError("MFA verification required; POST /api/v1/auth/mfa/verify with your TOTP code")
    request.state.ctx = ctx
    return ctx


def require(perm: str):
    def _dep(ctx: AuthContext = Depends(get_ctx)) -> AuthContext:
        require_permission(ctx, perm)
        return ctx

    return _dep
