"""AgentPassport Python SDK.

Console operations (organisations, agents, capabilities, policies, evidence) and
agent-side request signing, delegation and receipt verification.
"""

from .client import (
    AgentCredentials,
    AgentPassportClient,
    AgentRegistration,
    ApiError,
    ExecutionResult,
    canonical_json,
    decode_capability_token,
    sign_request_payload,
)

__version__ = "0.1.0"
__all__ = [
    "AgentCredentials", "AgentPassportClient", "AgentRegistration", "ApiError", "ExecutionResult",
    "canonical_json", "decode_capability_token", "sign_request_payload",
]
