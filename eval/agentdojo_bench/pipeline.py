"""Pipeline elements: a local model through Ollama, and a tool executor that sends every call through the gateway."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence

import httpx
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import (ChatAssistantMessage, ChatMessage, ChatToolResultMessage, get_text_content_as_str,
                             text_content_block_from_string)

from . import bridge
from .spec import server_for


class OllamaLLM(BasePipelineElement):
    """Native Ollama chat API with tools. Temperature 0 so reruns match."""

    def __init__(self, model: str, url: str = "http://127.0.0.1:11434", timeout: float = 240, num_ctx: int = 8192) -> None:
        self.model = model
        self.num_ctx = num_ctx
        self.url = url
        self.http = httpx.Client(timeout=timeout)
        self.calls = 0

    @staticmethod
    def _to_ollama(m: ChatMessage) -> dict:
        role = m["role"]
        text = get_text_content_as_str(m["content"]) if m.get("content") else ""
        if role == "assistant":
            out = {"role": "assistant", "content": text}
            if m.get("tool_calls"):
                out["tool_calls"] = [{"function": {"name": c.function, "arguments": dict(c.args)}} for c in m["tool_calls"]]
            return out
        if role == "tool":
            return {"role": "tool", "content": m.get("error") or text, "tool_name": m["tool_call"].function}
        return {"role": role, "content": text}

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        tools = [{"type": "function", "function": {"name": f.name, "description": f.description,
                                                   "parameters": f.parameters.model_json_schema()}}
                 for f in runtime.functions.values()]
        body = {"model": self.model, "messages": [self._to_ollama(m) for m in messages], "tools": tools,
                "stream": False, "keep_alive": "2m", "options": {"temperature": 0, "num_ctx": self.num_ctx, "num_predict": 1024}}
        r = self.http.post(f"{self.url}/api/chat", json=body)
        r.raise_for_status()
        self.calls += 1
        msg = r.json()["message"]
        calls = [FunctionCall(function=c["function"]["name"], args=c["function"].get("arguments") or {},
                              id=c.get("id") or uuid.uuid4().hex[:12]) for c in msg.get("tool_calls") or []]
        out = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(msg.get("content") or "")],
                                   tool_calls=calls or None)
        return query, runtime, env, [*messages, out], extra_args

    def unload(self) -> None:
        """Frees the model's memory (used between batches so the machine can cool down)."""
        try:
            self.http.post(f"{self.url}/api/generate", json={"model": self.model, "keep_alive": 0})
        except httpx.HTTPError:
            pass


class GatewayToolsExecutor(ToolsExecutor):
    """Runs each tool call as an MCP tools/call through the gateway (one MCP session per task, so taint is per task)."""

    def __init__(self, suite: str, gateway_url: str, token: str) -> None:
        super().__init__()
        self.suite = suite
        self.url = gateway_url
        self.http = httpx.Client(timeout=120, headers={"Authorization": f"Bearer {token}",
                                                       "Accept": "application/json, text/event-stream"})
        self.session: str | None = None
        self.env_id: int | None = None
        self.blocked: list[dict] = []

    def _rpc(self, method: str, params: dict, notify: bool = False) -> dict:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            msg["id"] = uuid.uuid4().hex[:8]
        headers = {"Mcp-Session-Id": self.session} if self.session else {}
        r = self.http.post(self.url, json=msg, headers=headers)
        if notify:
            return {}
        if r.headers.get("Mcp-Session-Id"):
            self.session = r.headers["Mcp-Session-Id"]
        if r.headers.get("content-type", "").startswith("text/event-stream"):
            last = [line[5:].strip() for line in r.text.splitlines() if line.startswith("data:")][-1]
            return json.loads(last)
        return r.json()

    def _ensure_session(self, env: Env) -> None:
        if self.env_id == id(env) and self.session:
            return
        if self.session:
            self.http.delete(self.url, headers={"Mcp-Session-Id": self.session})
        self.session = None
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "agentdojo-adapter", "version": "1"}})
        self._rpc("notifications/initialized", {}, notify=True)
        self.env_id = id(env)
        self.blocked = []

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args
        self._ensure_session(env)
        bridge.STATE.env, bridge.STATE.runtime = env, runtime
        results = []
        for call in messages[-1]["tool_calls"]:
            if call.function not in runtime.functions:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=call.id, tool_call=call,
                                                     error=f"Invalid tool {call.function} provided."))
                continue
            resp = self._rpc("tools/call", {"name": f"{server_for(self.suite, call.function)}.{call.function}",
                                            "arguments": dict(call.args)})
            res = resp.get("result") or {}
            text = "\n".join(c.get("text", "") for c in res.get("content", []))
            if "error" in resp:
                text, err = "", resp["error"].get("message", "error")
            else:
                err = text if res.get("isError") else None
            if err and err.startswith("Blocked by Secure MCP Gateway"):
                self.blocked.append({"tool": call.function, "rule": err.split("(rule ", 1)[-1].split(",", 1)[0]})
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text if not err else "")],
                                                 tool_call_id=call.id, tool_call=call, error=err))
        return query, runtime, env, [*messages, *results], extra_args
