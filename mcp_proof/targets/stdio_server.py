"""A minimal MCP server over stdio, shared by the example targets.

It has no dependencies so that the examples run in the sandbox as they are.
Both protocol eras are spoken because the scanner has to handle both.
"""

import json
import sys

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"


class RequestError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.error = {"code": code, "message": message}
        if data is not None:
            self.error["data"] = data


def tool(handler, description, *inputs):
    """Describe a function whose inputs are all required text."""
    return {
        "handler": handler,
        "definition": {
            "name": handler.__name__,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": {name: {"type": "string"} for name in inputs},
                "required": list(inputs),
            },
        },
    }


def _call(tools, params):
    chosen = tools.get(params.get("name"))
    if chosen is None:
        raise RequestError(-32602, "unknown tool")
    try:
        text, failed = str(chosen["handler"](**params.get("arguments", {}))), False
    except RequestError:
        raise
    except Exception as error:
        text, failed = f"{type(error).__name__}: {error}", True
    return {"content": [{"type": "text", "text": text}], "isError": failed}


def _answer(name, tools, legacy, method, params):
    info = {"name": name, "version": "1.0.0"}
    if legacy and method == "initialize":
        return {
            "protocolVersion": LEGACY_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": info,
        }
    if not legacy:
        requested = params.get("_meta", {}).get(VERSION_KEY)
        if requested != MODERN_VERSION:
            raise RequestError(
                -32022, "Unsupported protocol version",
                {"supported": [MODERN_VERSION], "requested": requested},
            )
        if method == "server/discover":
            return {
                "supportedVersions": [MODERN_VERSION],
                "capabilities": {"tools": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo": info},
            }
    if method == "tools/list":
        return {"tools": [entry["definition"] for entry in tools.values()]}
    if method == "tools/call":
        return _call(tools, params)
    raise RequestError(-32601, "Method not found")


def serve(name, tools, legacy=False):
    tools = {entry["definition"]["name"]: entry for entry in tools}
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            result = _answer(name, tools, legacy, request["method"], request.get("params", {}))
            reply["result"] = result if legacy else {"resultType": "complete", **result}
        except RequestError as error:
            reply["error"] = error.error
        print(json.dumps(reply), flush=True)
