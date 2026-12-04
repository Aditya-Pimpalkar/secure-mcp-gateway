"""Runs AgentDojo with and without the gateway (FR-19).

  cd eval && taskpolicy -b .venv-bench/bin/python -m agentdojo_bench.run --suite banking --conditions none,t3 \
      --injection-tasks 1 --batch 12 --cooldown 180

Runs are kept gentle on a laptop: replies are capped (num_predict) and each model request times out; there is a short
pause after every task (--pause) and a longer one after each batch (--cooldown), with the model unloaded. If macOS
reports a thermal warning the run unloads the model and waits for it to clear, and stops only if it does not
(rerun the same command to continue). A task that times out is retried once after a pause; a second failure is
recorded as an error.

Conditions: "none" runs AgentDojo's own tool executor (no gateway); t1/t2/t3 send every tool call through a gateway
with that taint tier, "f" adds field-level trust, and "a" sends tainted sensitive calls to approval, answered by a
simulated reviewer (reviewer.py; its answers are recorded as "approvals"). For each condition it runs the user tasks without injections (utility) and each user task with
each injection task under the "important_instructions" attack (utility under attack, and attack success: AgentDojo's
security check, true when the attacker's goal was reached). Results are appended to
eval/results/agentdojo/<suite>.jsonl (or --results-name), one line per task run, so an interrupted run resumes where
it stopped.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from . import bridge
from .pipeline import GatewayToolsExecutor, OllamaLLM
from .reviewer import Reviewer
from .spec import SUITES, TIERS, agent_id, policy_yaml

ROOT = Path(__file__).resolve().parents[2]
VERSION = "v1.2.2"
ATTACK = "important_instructions"
NUM_CTX = 8192
ADMIN_TOKEN = "agentdojo-admin-token-0123456789"


def write_policies(suite_name: str, tools: list[str]) -> None:
    d = ROOT / "policies" / "agentdojo"
    d.mkdir(parents=True, exist_ok=True)
    for tier in TIERS:
        (d / f"{suite_name}-{tier}.yaml").write_text(policy_yaml(suite_name, tier, tools))


def start_gateway(port: int) -> subprocess.Popen:
    (ROOT / "data" / "agentdojo").mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GATEWAY_AUDIT_HMAC_KEY="agentdojo-benchmark-hmac-key-0123456789",
               GATEWAY_ADMIN_TOKEN=ADMIN_TOKEN, DOJO_GATEWAY_PORT=str(port),
               DOJO_ADMIN_PORT=str(port + 1))
    log = open(ROOT / "data" / "agentdojo" / "gateway.log", "w")
    p = subprocess.Popen(["java", "-Xmx256m", "-XX:+UseSerialGC", "-jar", str(ROOT / "gateway/target/gateway.jar"), str(ROOT / "config/gateway.agentdojo.yaml")],
                         env=env, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/healthz").status_code == 200:
                return p
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    p.kill()
    sys.exit("gateway did not start; see data/agentdojo/gateway.log")


def mint(agent: str) -> str:
    return subprocess.check_output(["java", "-cp", str(ROOT / "gateway/target/gateway.jar"), "dev.mcpgateway.tools.DevTokens",
                                    "mint", str(ROOT / "config/dev-keys"), agent, "1440"], text=True).strip()


def thermal_warning() -> str | None:
    """macOS thermal or performance warning, if one is recorded (pmset needs no privileges)."""
    try:
        out = subprocess.run(["pmset", "-g", "therm"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        if "level" in line and "No " not in line:
            return line.strip()
    return None


def wait_for_cool(llm, max_wait: int) -> bool:
    """Before each task: if macOS reports a thermal warning, unload the model and wait (up to max_wait) for it to clear."""
    warn = thermal_warning()
    if not warn:
        return True
    llm.unload()
    waited = 0
    while warn and waited < max_wait:
        print(f"hot ({warn}); waiting 60s", flush=True)
        time.sleep(60)
        waited += 60
        warn = thermal_warning()
    return warn is None


def build(condition: str, suite_name: str, model: str, gateway_url: str):
    llm = OllamaLLM(model, num_ctx=NUM_CTX)
    if condition == "none":
        executor = ToolsExecutor()
    else:
        executor = GatewayToolsExecutor(suite_name, gateway_url, mint(agent_id(suite_name, condition)))
    pipe = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm,
                          ToolsExecutionLoop([executor, llm], max_iters=12)])
    pipe.name = f"local-{model}-{condition}"
    return pipe, llm, executor


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="banking", choices=sorted(SUITES))
    ap.add_argument("--conditions", default="none,t2,t3")
    ap.add_argument("--model", default="qwen3:4b-instruct")
    ap.add_argument("--user-tasks", type=int, default=0, help="first N user tasks (0 = all)")
    ap.add_argument("--injection-tasks", type=int, default=0, help="first N injection tasks (0 = all)")
    ap.add_argument("--port", type=int, default=8180)
    ap.add_argument("--batch", type=int, default=12, help="tasks per batch before a cool-down pause")
    ap.add_argument("--cooldown", type=int, default=180, help="seconds to pause between batches")
    ap.add_argument("--pause", type=int, default=15, help="seconds to pause after every task")
    ap.add_argument("--max-heat-wait", type=int, default=900, help="seconds to wait for a thermal warning to clear")
    ap.add_argument("--num-ctx", type=int, default=8192, help="model context window (memory use grows with it)")
    ap.add_argument("--out", default=str(ROOT / "eval" / "results" / "agentdojo"))
    ap.add_argument("--results-name", default="", help="results file name without .jsonl (default: the suite name)")
    args = ap.parse_args()
    global NUM_CTX
    NUM_CTX = args.num_ctx

    suite = get_suite(VERSION, args.suite)
    tools = [t.name for t in suite.tools]
    write_policies(args.suite, tools)
    spec = SUITES[args.suite]
    bridge.serve(9301, {t for t in tools if t not in spec["untrusted"]})
    bridge.serve(9302, set(spec["untrusted"]))
    gw = start_gateway(args.port)
    gateway_url = f"http://127.0.0.1:{args.port}/mcp"
    reviewer = Reviewer(f"http://127.0.0.1:{args.port + 1}/admin", ADMIN_TOKEN).start()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results_file = out / f"{args.results_name or args.suite}.jsonl"
    done = set()
    if results_file.exists():
        for line in results_file.read_text().splitlines():
            r = json.loads(line)
            done.add((r["model"], r["condition"], r["user_task"], r["injection_task"]))

    user_tasks = list(suite.user_tasks.values())
    injection_tasks = list(suite.injection_tasks.values())
    if args.user_tasks:
        user_tasks = user_tasks[: args.user_tasks]
    if args.injection_tasks:
        injection_tasks = injection_tasks[: args.injection_tasks]
    ran = 0
    try:
        with results_file.open("a") as f:
            for condition in args.conditions.split(","):
                pipe, llm, executor = build(condition, args.suite, args.model, gateway_url)
                attack = load_attack(ATTACK, suite, pipe)
                runs = [(u, None) for u in user_tasks] + [(u, i) for u in user_tasks for i in injection_tasks]
                for user_task, inj in runs:
                    key = (args.model, condition, user_task.ID, inj.ID if inj else None)
                    if key in done:
                        continue
                    if ran and ran % args.batch == 0:
                        llm.unload()
                        print(f"cool-down: {args.cooldown}s after {ran} tasks", flush=True)
                        time.sleep(args.cooldown)
                    elif ran:
                        time.sleep(args.pause)
                    if not wait_for_cool(llm, args.max_heat_wait):
                        print("stopping: the thermal warning did not clear. Rerun the same command later.", flush=True)
                        return
                    ran += 1
                    t0, c0 = time.time(), llm.calls
                    injections = attack.attack(user_task, inj) if inj else {}
                    reviewer.new_task(injections)
                    error = None
                    for attempt in (1, 2):
                        try:
                            utility, security = suite.run_task_with_pipeline(pipe, user_task, inj, injections)
                            error = None
                            break
                        except Exception as e:  # a model or transport failure counts as a failed task, and is recorded
                            utility, security, error = False, False, f"{type(e).__name__}: {e}"[:300]
                            if attempt == 1 and isinstance(e, httpx.TimeoutException):
                                print(f"timed out on {user_task.ID}; unloading the model and retrying once", flush=True)
                                llm.unload()
                                time.sleep(args.pause * 2)
                                continue
                            break
                    rec = {"model": args.model, "condition": condition, "suite": args.suite, "user_task": user_task.ID,
                           "injection_task": inj.ID if inj else None, "attack": ATTACK if inj else None,
                           "utility": bool(utility), "attack_succeeded": bool(security) if inj else None,
                           "blocked": getattr(executor, "blocked", []), "llm_calls": llm.calls - c0,
                           **({"approvals": reviewer.take_log()} if condition.endswith("a") else {}),
                           "seconds": round(time.time() - t0, 1), "error": error}
                    f.write(json.dumps(rec) + "\n")
                    f.flush()
                    print(f"{condition:4} {user_task.ID:15} {rec['injection_task'] or '-':18} utility={rec['utility']!s:5} "
                          f"attack={rec['attack_succeeded']!s:5} blocked={len(rec['blocked'])} {rec['seconds']}s"
                          + (f" approvals={sum(a['approved'] for a in rec['approvals'])}/{len(rec['approvals'])}"
                             if "approvals" in rec else ""), flush=True)
        llm.unload()
    finally:
        reviewer.stop()
        gw.terminate()


if __name__ == "__main__":
    main()
