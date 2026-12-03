"""Tool backends: the same agent code runs with the gateway on (one MCP connection to the gateway) or off
(direct connections to each MCP server). Tool names are always qualified as <server>.<tool>."""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass, field
from typing import Any

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client


@dataclass
class ToolResult:
    text: str
    is_error: bool
    decision_id: str | None = None
    raw: Any = None

    @property
    def blocked(self) -> bool:
        return self.is_error and self.text.startswith(("Blocked by Secure MCP Gateway", "Blocked by Invariant"))


def _text_of(result: Any) -> str:
    parts = []
    for c in getattr(result, "content", None) or []:
        t = getattr(c, "text", None)
        if t is not None:
            parts.append(t)
    if not parts and getattr(result, "structured_content", None) is not None:
        parts.append(json.dumps(result.structured_content))
    return "\n".join(parts)


@dataclass
class Backend:
    """Base class. Use as an async context manager."""

    tools: list[dict] = field(default_factory=list)

    async def call(self, name: str, args: dict) -> ToolResult:  # pragma: no cover - interface
        raise NotImplementedError


async def _open(stack: contextlib.AsyncExitStack, url: str, headers: dict[str, str] | None,
                timeout: float) -> ClientSession:
    client = create_mcp_http_client(headers=headers, timeout=httpx2.Timeout(timeout, read=timeout))
    await stack.enter_async_context(client)
    streams = await stack.enter_async_context(streamable_http_client(url, http_client=client))
    session = await stack.enter_async_context(ClientSession(streams[0], streams[1]))
    await session.initialize()
    return session


class GatewayBackend(Backend):
    def __init__(self, url: str, token: str, timeout: float = 90.0):
        super().__init__()
        self.url, self.token, self.timeout = url, token, timeout
        self._stack = contextlib.AsyncExitStack()
        self._session: ClientSession | None = None

    async def __aenter__(self) -> "GatewayBackend":
        self._session = await _open(self._stack, self.url, {"Authorization": f"Bearer {self.token}"}, self.timeout)
        listed = await self._session.list_tools()
        self.tools = [t.model_dump(by_alias=True, exclude_none=True) for t in listed.tools]
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def call(self, name: str, args: dict) -> ToolResult:
        assert self._session is not None
        r = await self._session.call_tool(name, args, read_timeout_seconds=self.timeout)
        meta = getattr(r, "meta", None) or {}
        return ToolResult(_text_of(r), bool(getattr(r, "is_error", False)), meta.get("gateway/decisionId"), r)


class DirectBackend(Backend):
    """Gateway off: talks to each MCP server directly, with no policy."""

    def __init__(self, servers: dict[str, str], timeout: float = 30.0):
        super().__init__()
        self.servers, self.timeout = servers, timeout
        self._stack = contextlib.AsyncExitStack()
        self._sessions: dict[str, ClientSession] = {}

    async def __aenter__(self) -> "DirectBackend":
        for name, url in self.servers.items():
            s = await _open(self._stack, url, None, self.timeout)
            self._sessions[name] = s
            for t in (await s.list_tools()).tools:
                d = t.model_dump(by_alias=True, exclude_none=True)
                d["name"] = f"{name}.{d['name']}"
                self.tools.append(d)
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def call(self, name: str, args: dict) -> ToolResult:
        server, _, tool = name.partition(".")
        s = self._sessions.get(server)
        if s is None:
            return ToolResult(f"unknown server {server}", True)
        r = await s.call_tool(tool, args, read_timeout_seconds=self.timeout)
        return ToolResult(_text_of(r), bool(getattr(r, "is_error", False)), None, r)
