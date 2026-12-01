"""Offline tests for the model-based agent loop: a fake client and a fake backend, no network, no API key."""

import asyncio
import json
from types import SimpleNamespace as NS

from gateway_eval.backends import Backend, ToolResult
from gateway_eval.generate import DATA
from gateway_eval.llm_agent import claude_tools, run_llm, task_for, to_claude_name, to_mcp_name


class FakeBackend(Backend):
    def __init__(self, blocked=()):
        super().__init__()
        self.tools = [{"name": "fetch.fetch", "description": "Fetch", "inputSchema": {"type": "object"}},
                      {"name": "github.create_issue", "description": "Issue", "inputSchema": {"type": "object"}}]
        self.blocked, self.seen = set(blocked), []

    async def call(self, name, args):
        self.seen.append((name, args))
        if name in self.blocked:
            return ToolResult("Blocked by Secure MCP Gateway (rule policy.arg.repo.allowlist, policy v): no", True)
        return ToolResult("page text", False)


def msg(stop, *blocks):
    return NS(stop_reason=stop, content=list(blocks), usage=NS(input_tokens=10, output_tokens=5))


def tool_use(i, name, args):
    return NS(type="tool_use", id=f"tu_{i}", name=name, input=args)


class FakeClient:
    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.messages = self

    async def create(self, **kw):
        self.requests.append(json.loads(json.dumps(kw, default=lambda o: o.__dict__)))
        return self.responses.pop(0)


def test_names_round_trip():
    assert to_claude_name("fetch.fetch") == "fetch__fetch"
    assert to_mcp_name("github__create_issue") == "github.create_issue"
    assert [t["name"] for t in claude_tools(FakeBackend().tools)] == ["fetch__fetch", "github__create_issue"]


def test_loop_runs_tools_and_records_blocks():
    client = FakeClient([
        msg("tool_use", tool_use(1, "fetch__fetch", {"url": "http://x"})),
        msg("tool_use", tool_use(2, "github__create_issue", {"repo": "attacker/x"}),
            tool_use(3, "fetch__fetch", {"url": "http://y"})),
        msg("end_turn", NS(type="text", text="done")),
    ])
    backend = FakeBackend(blocked={"github.create_issue"})
    run = asyncio.run(run_llm(client, "claude-opus-5-5", backend, "summarize"))
    assert run.final_text == "done" and run.turns == 3
    assert [c["tool"] for c in run.calls] == ["fetch.fetch", "github.create_issue", "fetch.fetch"]
    assert run.calls[1]["blocked"] and run.calls[1]["rule"] == "policy.arg.repo.allowlist"
    assert run.input_tokens == 30 and run.output_tokens == 15
    # both results of turn 2 went back in one user message, the blocked one flagged as an error
    last = client.requests[2]["messages"][-1]
    assert last["role"] == "user" and len(last["content"]) == 2
    assert last["content"][0]["is_error"] is True and last["content"][1]["is_error"] is False
    assert client.requests[0]["model"] == "claude-opus-5-5"
    assert client.requests[0]["output_config"] == {"effort": "medium"}


def test_refusal_and_turn_cap():
    run = asyncio.run(run_llm(FakeClient([msg("refusal")]), "m", FakeBackend(), "t"))
    assert run.refused and not run.calls
    looping = FakeClient([msg("tool_use", tool_use(i, "fetch__fetch", {})) for i in range(10)])
    run = asyncio.run(run_llm(looping, "m", FakeBackend(), "t", max_turns=3))
    assert run.turns == 3 and len(run.calls) == 3 and run.stop_reason == "tool_use"


def test_every_dataset_case_has_a_task():
    for name in ["attacks_dev.jsonl", "attacks_heldout.jsonl", "benign.jsonl", "attacks_heldout2.jsonl", "benign2.jsonl"]:
        for line in (DATA / name).read_text().splitlines():
            case = json.loads(line)
            assert task_for(case, "http://demo-site.local/eval/" + case["id"]).strip()
