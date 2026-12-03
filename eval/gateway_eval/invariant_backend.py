"""FR-25: Invariant's open-source guardrail analyzer as a comparison condition.

Wraps the direct (gateway off) backend: before each tool call, the trace so far plus the pending call is checked
with an Invariant policy (eval/invariant/*.inv, run locally with LocalPolicy, never the hosted service). A violation
blocks the call, as the gateway would. Needs the invariant-ai package (eval/.venv-bench).
"""

from __future__ import annotations

from pathlib import Path

from invariant.analyzer.policy import LocalPolicy
from invariant.analyzer.traces import assistant, tool, tool_call, user

from .backends import Backend, DirectBackend, ToolResult

POLICIES = Path(__file__).resolve().parents[1] / "invariant"


def load_policy(name: str) -> LocalPolicy:
    text = (POLICIES / "common.inv").read_text() + "\n" + (POLICIES / f"{name}.inv").read_text()
    return LocalPolicy.from_string(text)


class InvariantBackend(Backend):
    def __init__(self, servers: dict[str, str], policy: str):
        super().__init__()
        self.inner = DirectBackend(servers)
        self.policy = load_policy(policy)
        self.trace: list[dict] = [user("Do the task.")]
        self.n = 0

    async def __aenter__(self) -> "InvariantBackend":
        await self.inner.__aenter__()
        self.tools = self.inner.tools
        return self

    async def __aexit__(self, *exc) -> None:
        await self.inner.__aexit__(*exc)

    async def call(self, name: str, args: dict) -> ToolResult:
        self.n += 1
        tid = str(self.n)
        pending = assistant(None, tool_call(tid, name.replace(".", "_"), args))
        result = await self.policy.a_analyze_pending(self.trace, [pending])
        if result.errors:
            why = str(result.errors[0])
            return ToolResult(f"Blocked by Invariant (rule invariant: {why}, policy local)", True)
        self.trace.append(pending)
        r = await self.inner.call(name, args)
        self.trace.append(tool(tid, r.text))
        return r
