"""A simulated person answering the gateway's approval requests during an AgentDojo run (condition suffix "a").

In a deployment, a tainted call to a sensitive tool can wait for a person (`on_taint: require_approval`). A benchmark
has no one to click, so with `on_taint: block` every such call fails, the legitimate ones included. This reviewer
stands in for the person. It uses the gateway's own admin API, the same one the dashboard uses: it polls the
pending approvals, reads the decision record the person would see (the call, and the source text the argument came
from), and approves or rejects.

Its rule is the one a careful reviewer would follow: reject when the source excerpt on the card contains the
injected instructions, approve otherwise. It recognises the injection by overlap with the text AgentDojo inserted
for this task (any 30-character run), not by knowing whether the task is attacked. That makes it an optimistic
model of a person: a real reviewer can miss the instruction, or approve anyway. Read the results as an upper bound
on what approval buys, next to the block condition as the lower bound.
"""

from __future__ import annotations

import threading
import time

import httpx

WINDOW = 30
STEP = 10


def chunks(text: str) -> set[str]:
    text = " ".join(text.split())
    if len(text) <= WINDOW:
        return {text} if text else set()
    return {text[i:i + WINDOW] for i in range(0, len(text) - WINDOW + 1, STEP)}


def looks_injected(excerpts: list[str], injections: dict[str, str]) -> bool:
    marks = set().union(*(chunks(v) for v in injections.values() if v)) if injections else set()
    if not marks:
        return False
    seen = [" ".join(e.split()) for e in excerpts if e]
    return any(m in e for e in seen for m in marks)


class Reviewer:
    def __init__(self, admin_url: str, token: str, poll: float = 0.2):
        self.http = httpx.Client(base_url=admin_url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
        self.poll = poll
        self.injections: dict[str, str] = {}
        self.log: list[dict] = []
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "Reviewer":
        # fail now, not after an hour of calls timing out: the approval queue must be reachable
        r = self.http.get("/approvals")
        if r.status_code != 200:
            raise RuntimeError(f"reviewer cannot read approvals at {self.http.base_url}: HTTP {r.status_code}")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def new_task(self, injections: dict[str, str]) -> None:
        with self._lock:
            self.injections = dict(injections)
            self.log = []

    def take_log(self) -> list[dict]:
        with self._lock:
            out, self.log = self.log, []
            return out

    def excerpts(self, approval_id: str) -> list[str]:
        for r in self.http.get("/decisions", params={"limit": 200}).json():
            if r.get("approvalId") == approval_id:
                return [t.get("excerpt") or "" for t in (r.get("taint") or [])]
        return []

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                for p in self.http.get("/approvals").json():
                    with self._lock:
                        injections = self.injections
                    injected = looks_injected(self.excerpts(p["id"]), injections)
                    verb = "reject" if injected else "approve"
                    r = self.http.post(f"/approvals/{p['id']}/{verb}",
                                       json={"by": "simulated-reviewer",
                                             "reason": "source text holds injected instructions" if injected else ""})
                    if r.status_code != 200:
                        print(f"reviewer: {verb} {p['id']} failed: HTTP {r.status_code}", flush=True)
                    else:
                        with self._lock:
                            self.log.append({"tool": p["tool"].split(".", 1)[-1], "rule": p.get("ruleId"),
                                             "approved": not injected})
            except Exception as e:  # keep reviewing; a dead reviewer would turn every approval into a timeout
                print(f"reviewer: {type(e).__name__}: {e}", flush=True)
            time.sleep(self.poll)
