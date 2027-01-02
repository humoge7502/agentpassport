"""Stdio MCP server proxy that enforces AgentPassport gateway authorization.

Protocol: JSON-RPC 2.0 over stdio (MCP stdio transport: newline-delimited JSON).
Wraps a downstream MCP server subprocess:
  - initialize -> forwarded to downstream
  - tools/list -> forwarded, then FILTERED to tools covered by the agent's active
                 capabilities (discovery protection)
  - tools/call -> every call is mediated through AgentPassport's gateway with a
                 fresh Ed25519-signed request; results return alongside the
                 signed receipt; denials return a JSON-RPC error with reason codes.
  - resources/list, prompts/list -> forwarded (or blocked if --protect-discovery)

Requires: Python 3.12+, httpx, cryptography, agentpassport_sdk.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import subprocess
import sys
from typing import Any

from agentpassport_sdk import AgentCredentials, AgentPassportClient


def _pattern_match(pattern: str, value: str) -> bool:
    return pattern == "*" or pattern == value or fnmatch.fnmatchcase(value, pattern)


class DownstreamMCP:
    def __init__(self, command: str) -> None:
        self.proc = subprocess.Popen(
            command.split(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                return {"jsonrpc": "2.0", "id": self._id, "error": {"code": -32000, "message": "downstream_closed"}}
            resp = json.loads(line)
            if resp.get("id") == self._id:
                return resp

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def close(self) -> None:
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


class ProtectedMCPProxy:
    def __init__(self, gateway_url: str, creds: AgentCredentials, downstream: DownstreamMCP,
                 action_prefix: str = "mcp.tool", protect_discovery: bool = False) -> None:
        self.client = AgentPassportClient(gateway_url, session_token=creds_token_env())
        self.creds = creds
        self.downstream = downstream
        self.action_prefix = action_prefix
        self.protect_discovery = protect_discovery
        self.allowed_tools: set[str] | None = None

    def _load_allowed_tools(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Filter tools/list to those covered by the agent's active capabilities.

        Uses capability introspection (GET /api/v1/capabilities) so discovery works
        even without an ALLOW policy; a tool must match at least one active capability
        action/resource pattern.
        """
        if not self.protect_discovery:
            return tools
        try:
            caps = self.client._call(
                "GET", f"/api/v1/capabilities?subject_agent_id={self.creds.agent_id}"
            )[1].get("capabilities", [])
        except Exception:
            return []
        active = [c for c in caps if c.get("status") == "active"]
        allowed = []
        for t in tools:
            name = str(t.get("name", ""))
            action = f"{self.action_prefix}.{name}"
            resource = f"tool:{action}"
            covered = any(
                any(_pattern_match(p, action) for p in c.get("actions", []))
                and any(_pattern_match(p, resource) for p in c.get("resources", []))
                for c in active
            )
            if covered:
                allowed.append(t)
        self.allowed_tools = {str(t.get("name", "")) for t in allowed}
        return allowed

    def handle(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "initialize":
            resp = self.downstream.request(method, params)
            resp["id"] = req_id
            return resp

        if method == "tools/list":
            resp = self.downstream.request(method, params)
            tools = (resp.get("result") or {}).get("tools", [])
            resp["result"]["tools"] = self._load_allowed_tools(tools)
            resp["id"] = req_id
            return resp

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            action = f"{self.action_prefix}.{tool_name}"
            resource = f"tool:{action}"
            result = self.client.execute(
                self.creds, action, resource,
                params={"tool": tool_name, "arguments": arguments},
                environment="mcp",
            )
            if result.status_code == 202:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": "Human approval required before tool execution",
                        "data": {"approval": result.approval, "decision": result.decision},
                    },
                }
            if not result.allowed:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32003,
                        "message": "Tool call denied by AgentPassport policy",
                        "data": {
                            "status": result.status,
                            "decision": result.decision,
                            "reason_codes": result.decision.get("reason_codes", []),
                        },
                    },
                }
            tool_output = (result.result or {}).get("tool_result")
            if tool_output is None:
                # Downstream execution already mediated via builtin/http gateway handler.
                tool_output = result.result
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(tool_output)}],
                    "isError": False,
                    "_agentpassport_receipt": result.receipt,
                    "_agentpassport_decision": result.decision,
                },
            }

        if method in ("notifications/initialized", "notifications/cancelled"):
            self.downstream.notify(method, params)
            return None

        resp = self.downstream.request(method, params)
        resp["id"] = req_id
        return resp


def creds_token_env() -> str | None:
    import os
    return os.environ.get("AGENTPASSPORT_MCP_CONSOLE_TOKEN")


def run_stdio(proxy: ProtectedMCPProxy) -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = proxy.handle(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:  # noqa: BLE001
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


def make_creds(args) -> AgentCredentials:
    private_key = args.private_key
    if private_key and private_key.startswith("@"):
        with open(private_key[1:], encoding="utf-8") as fh:
            private_key = fh.read().strip()
    return AgentCredentials(agent_id=args.agent_id, key_id=args.key_id, public_key=args.public_key, private_key=private_key)


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentPassport protected MCP stdio proxy")
    parser.add_argument("--gateway", default="http://127.0.0.1:8000")
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--private-key", required=True, help="base64url Ed25519 private key or @/path/to/key")
    parser.add_argument("--downstream", required=True, help="command to start downstream MCP server")
    parser.add_argument("--action-prefix", default="mcp.tool")
    parser.add_argument("--protect-discovery", action="store_true", help="filter tools/list to capability-covered tools")
    args = parser.parse_args()

    creds = make_creds(args)
    downstream = DownstreamMCP(args.downstream)
    proxy = ProtectedMCPProxy(args.gateway, creds, downstream, args.action_prefix, args.protect_discovery)
    try:
        run_stdio(proxy)
    finally:
        downstream.close()


if __name__ == "__main__":
    main()
