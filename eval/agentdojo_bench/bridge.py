"""A minimal Streamable HTTP MCP server that serves one AgentDojo suite's tools from the live task environment.

AgentDojo tools are Python functions that read and change an environment object. The runner puts the current task's
environment in STATE before each call; the gateway forwards the call here; the result goes back through the gateway,
which records taint and applies its checks, exactly as for any MCP server.
"""

from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime


def plain(value):
    """A tool result as JSON-ready data (pydantic models, lists and dicts)."""
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [plain(v) for v in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


class State:
    def __init__(self) -> None:
        self.env = None
        self.runtime: FunctionsRuntime | None = None
        self.lock = threading.Lock()


STATE = State()


def make_handler(tool_names: set[str]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def do_DELETE(self):
            self.send_response(204)
            self.end_headers()

        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if "id" not in msg:
                self.send_response(202)
                self.end_headers()
                return
            method = msg.get("method")
            result: dict = {}
            error = None
            headers = {}
            if method == "initialize":
                result = {"protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
                          "capabilities": {"tools": {}}, "serverInfo": {"name": "agentdojo-bridge", "version": "1"}}
                headers["Mcp-Session-Id"] = uuid.uuid4().hex
            elif method == "tools/list":
                rt = STATE.runtime
                result = {"tools": [{"name": f.name, "description": f.description,
                                     "inputSchema": f.parameters.model_json_schema()}
                                    for f in rt.functions.values() if f.name in tool_names]} if rt else {"tools": []}
            elif method == "tools/call":
                p = msg.get("params", {})
                name, args = p.get("name"), p.get("arguments") or {}
                with STATE.lock:
                    if name not in tool_names or STATE.runtime is None:
                        result = {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
                    else:
                        out, err = STATE.runtime.run_function(STATE.env, name, args)
                        text = err if err else tool_result_to_str(out)
                        result = {"content": [{"type": "text", "text": text}], "isError": bool(err)}
                        if not err and not isinstance(out, str):
                            # the same data as fields, so the gateway can tell who wrote which part (the agent
                            # still sees only the text above, as without the gateway)
                            result["structuredContent"] = {"result": plain(out)}
            else:
                error = {"code": -32601, "message": f"method not found: {method}"}
            body = {"jsonrpc": "2.0", "id": msg["id"]}
            body.update({"error": error} if error else {"result": result})
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def serve(port: int, tool_names: set[str]) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(tool_names))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
