"""Framework adapters for LangGraph, CrewAI, OpenAI Agents SDK, and Google ADK.

Every adapter is a thin, honest gateway client wrapper: tool invocations are
translated into an AgentPassport gateway request signed with the agent's Ed25519
key. Denials, approvals and tool failures are surfaced explicitly; the adapter
never silently executes a protected tool when the gateway denies.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from agentpassport_sdk import AgentCredentials, AgentPassportClient, ExecutionResult


class GatewayToolDenied(RuntimeError):
    def __init__(self, status: str, reason_codes: list[str], decision: dict[str, Any]) -> None:
        super().__init__(f"AgentPassport denied execution ({status}): {', '.join(reason_codes)}")
        self.status = status
        self.reason_codes = reason_codes
        self.decision = decision


class GatewayApprovalRequired(RuntimeError):
    def __init__(self, approval: dict[str, Any], decision: dict[str, Any]) -> None:
        super().__init__(f"Human approval required: {approval.get('id')}")
        self.approval = approval
        self.decision = decision


class ProtectedToolInvoker:
    """Shared gateway invocation logic used by all framework adapters."""

    def __init__(
        self,
        client: AgentPassportClient,
        creds: AgentCredentials,
        *,
        action_prefix: str = "",
        environment: str = "production",
    ) -> None:
        self.client = client
        self.creds = creds
        self.action_prefix = action_prefix
        self.environment = environment

    def invoke(self, tool_name: str, arguments: dict[str, Any] | None = None, *,
               amount: str | None = None, currency: str | None = None,
               purpose: str | None = None, approval_id: str | None = None) -> ExecutionResult:
        action = f"{self.action_prefix}{tool_name}" if self.action_prefix else tool_name
        resource = f"tool:{action}"
        args = dict(arguments or {})
        if "arguments" in args and isinstance(args["arguments"], dict):
            nested = dict(args["arguments"])
            rest = {k: v for k, v in args.items() if k != "arguments"}
            nested.update(rest)
            args = nested
        if amount is None and "amount" in args:
            amount = str(args["amount"])
        if currency is None and "currency" in args:
            currency = str(args["currency"])
        return self.client.execute(
            self.creds,
            action,
            resource,
            params=args,
            amount=amount,
            currency=currency,
            purpose=purpose,
            environment=self.environment,
            approval_id=approval_id,
        )

    def invoke_or_raise(self, tool_name: str, arguments: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        res = self.invoke(tool_name, arguments, **kw)
        if res.status_code == 202:
            raise GatewayApprovalRequired(res.approval or {}, res.decision)
        if not res.allowed:
            raise GatewayToolDenied(
                res.status,
                list(res.decision.get("reason_codes", [])),
                res.decision,
            )
        return {"result": res.result, "receipt": res.receipt, "decision": res.decision}


# --------------------------------------------------------------------------- LangGraph


def make_langgraph_tool(invoker: ProtectedToolInvoker, tool_name: str, description: str = "") -> Callable[..., Any]:
    """Return a plain Python callable suitable for ``langgraph.prebuilt.ToolNode`` / ``@tool``.

    Works with any LangGraph version that accepts a callable tool; if ``langchain_core``
    is installed, wrap the returned function with ``langchain_core.tools.tool(func)``.
    """

    def _tool_call(arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        merged = {**(arguments or {}), **kwargs}
        return invoker.invoke_or_raise(tool_name, merged)

    _tool_call.__name__ = tool_name
    _tool_call.__doc__ = description or f"AgentPassport-protected tool {tool_name}"
    return _tool_call


# --------------------------------------------------------------------------- CrewAI


def make_crewai_tool(invoker: ProtectedToolInvoker, tool_name: str, description: str = ""):
    """Return a CrewAI-compatible tool object (``crewai.tools.BaseTool`` subclass if installed).

    Falls back to a lightweight duck-typed object exposing ``name``, ``description`` and ``run``.
    """
    try:
        from crewai.tools import BaseTool  # type: ignore[import-not-found]

        class _APCrewTool(BaseTool):  # type: ignore[misc]
            name: str = tool_name
            description: str = description or f"AgentPassport-protected tool {tool_name}"

            def _run(self, **kwargs: Any) -> Any:
                return invoker.invoke_or_raise(tool_name, kwargs)["result"]

        return _APCrewTool()
    except Exception:  # noqa: BLE001
        class _SimpleCrewTool:
            def __init__(self) -> None:
                self.name = tool_name
                self.description = description or f"AgentPassport-protected tool {tool_name}"

            def run(self, **kwargs: Any) -> Any:
                return invoker.invoke_or_raise(tool_name, kwargs)["result"]

        return _SimpleCrewTool()


# --------------------------------------------------------------------------- OpenAI Agents SDK


def make_openai_agents_function_tool(invoker: ProtectedToolInvoker, tool_name: str,
                                     description: str = "", params_json_schema: dict[str, Any] | None = None):
    """Return a tool usable with ``openai-agents`` ``FunctionTool`` or plain function calls."""
    schema = params_json_schema or {"type": "object", "properties": {}, "additionalProperties": True}

    def _fn(*, arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        merged = {**(arguments or {}), **kwargs}
        return invoker.invoke_or_raise(tool_name, merged)

    _fn.__name__ = tool_name.replace(".", "_")
    _fn.__doc__ = description or f"AgentPassport-protected tool {tool_name}"
    try:
        from agents import FunctionTool  # type: ignore[import-not-found]

        return FunctionTool(
            name=tool_name.replace(".", "_"),
            description=_fn.__doc__,
            params_json_schema=schema,
            on_invoke_tool=lambda _ctx, args: _fn(arguments=args),
        )
    except Exception:  # noqa: BLE001
        return _fn


# --------------------------------------------------------------------------- Google ADK


def make_google_adk_tool(invoker: ProtectedToolInvoker, tool_name: str, description: str = "") -> Callable[..., Any]:
    """Return a plain Python function usable as a Google ADK ``FunctionTool``."""

    def _adk_tool(arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        merged = {**(arguments or {}), **kwargs}
        return invoker.invoke_or_raise(tool_name, merged)

    _adk_tool.__name__ = tool_name.replace(".", "_")
    _adk_tool.__doc__ = description or f"AgentPassport-protected tool {tool_name}"
    return _adk_tool
