"""Typed error hierarchy. Every API error maps to a stable machine-readable code."""

from __future__ import annotations


class AgentPassportError(Exception):
    code = "agentpassport_error"
    http_status = 400

    def __init__(self, message: str, *, code: str | None = None, detail: dict | None = None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.detail = detail or {}


class NotFoundError(AgentPassportError):
    code = "not_found"
    http_status = 404


class ConflictError(AgentPassportError):
    code = "conflict"
    http_status = 409


class AuthenticationError(AgentPassportError):
    code = "authentication_failed"
    http_status = 401


class PermissionDeniedError(AgentPassportError):
    code = "permission_denied"
    http_status = 403


class ValidationError(AgentPassportError):
    code = "validation_error"
    http_status = 422


class ReplayError(AgentPassportError):
    code = "replay_detected"
    http_status = 409


class RevokedError(AgentPassportError):
    code = "revoked"
    http_status = 403


class QuotaExceededError(AgentPassportError):
    code = "quota_exceeded"
    http_status = 402


class RateLimitedError(AgentPassportError):
    code = "rate_limited"
    http_status = 429


class PolicyError(AgentPassportError):
    code = "policy_error"
    http_status = 400
