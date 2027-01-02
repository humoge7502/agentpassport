"""Fisher-Yates deterministic mock downstream MCP server for testing the proxy."""

from __future__ import annotations

import json
import sys


def handle(req: dict) -> dict:
    method = req.get("method", "")
    req_id = req.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-downstream", "version": "1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [
            {"name": "read_file", "description": "Read a file"},
            {"name": "delete_file", "description": "Delete a file"},
        ]}}
    if method == "tools/call":
        params = req.get("params") or {}
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": f"called {params.get('name')} with {json.dumps(params.get('arguments') or {})}"}],
            "isError": False,
        }}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "method not found"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        if "id" not in req:
            continue  # notification
        sys.stdout.write(json.dumps(handle(req)) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
