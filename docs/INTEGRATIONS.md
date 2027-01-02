# Integrations

All integrations below are implemented in this repository and verified by tests in
`tests/test_integrations.py` / `tests/test_sdk_python.py` / `sdk/typescript/tests/`.

| Integration | Implementation | Test | Compatibility / limits |
|-------------|---------------|------|------------------------|
| Python SDK | `sdk/python/agentpassport_sdk` | `tests/test_sdk_python.py` | Python 3.12+; httpx + cryptography |
| TypeScript SDK | `sdk/typescript` (`@agentpassport/sdk`) | `sdk/typescript/tests/sdk.test.mjs` | Node >= 20; zero runtime deps, uses `node:crypto` + `fetch` |
| HTTP API | FastAPI `/v1/gateway/*` + `/api/v1/*` | `tests/test_e2e_gateway.py` | Any language with Ed25519 + SHA-256 |
| MCP stdio proxy | `integrations/mcp/mcp_proxy.py` | `tests/test_integrations.py` | JSON-RPC 2.0 stdio; filters `tools/list`; mediates `tools/call`; tested against mock downstream |
| A2A-style verification | `integrations/a2a/verifier.py` | `tests/test_integrations.py` | Verifies issuer-signed credentials against local federation trust; not full A2A spec conformance |
| LangGraph | `integrations/frameworks/adapters.py::make_langgraph_tool` | `tests/test_integrations.py` | Returns callable usable with ToolNode; wrap with `langchain_core.tools.tool` if installed |
| CrewAI | `make_crewai_tool` | `tests/test_integrations.py` | Uses `BaseTool` if installed, else duck-typed fallback |
| OpenAI Agents SDK | `make_openai_agents_function_tool` | `tests/test_integrations.py` | Uses `FunctionTool` if `agents` installed, else plain callable |
| Google ADK | `make_google_adk_tool` | `tests/test_integrations.py` | Plain tool callable |

## Security notes
- All adapters raise `GatewayToolDenied` on denials and `GatewayApprovalRequired` on 202.
- The MCP proxy optionally filters discovery (`--protect-discovery`) using the non-executing
  policy simulator so denied tools are never listed to the model.
- Revocation takes effect immediately for every adapter (gateway rejects revoked agent/key/cap).
