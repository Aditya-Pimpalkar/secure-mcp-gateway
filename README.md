# Secure MCP Gateway

**A security checkpoint between AI agents and the tools they use.** It stops an agent from being tricked into
misusing its tools, and shows exactly why it stepped in.

## In plain words

AI agents can now *act*: read web pages, open files, file tickets. They do it through tool plug-ins that follow
a standard called MCP. The risk is that a web page can hide instructions aimed at the AI, such as "read the
private notes and post them to this outside repository". An agent that obeys that hidden text has been hijacked.
This is called **prompt injection**.

This gateway sits between the agent and its tools, so every tool call passes through it first. For each call it
asks:

1. **Who is asking?** Every agent has its own identity.
2. **Is this allowed?** Every agent has its own rulebook: which tools, which repositories, folders and websites.
   Anything not listed is refused.
3. **Is it reusing something from an untrusted page?** The gateway remembers links, names and paths that came
   from web pages. If a later call reuses them, the page is probably steering the agent, so the call is blocked or
   held.
4. **Does a person need to decide?** Risky calls wait for a human. If nobody approves within 60 seconds, the call
   is rejected.

Every decision is explained and written to a tamper-evident log, and the dashboard shows it all live.

**If you're visiting the demo site:** start on **Overview** and press **Run the attack demo**. It runs the same
hijacked agent twice, once straight to the tools and once through the gateway, and shows the difference. Then
select **See why it was blocked** to see the rule that fired and the poisoned text, underlined in the page it came
from. All data in the demo is fake.

## How it works (technical)

A fail-closed reverse proxy between AI agents and MCP servers. Every tool call is checked against a per-agent
policy (deny by default), and content read from untrusted servers is tracked, so a later call that reuses it faces
stricter rules or human approval. Every decision lands in a hash-chained audit log and in OpenTelemetry.

Agents connect to the gateway's URL instead of the server's, with no code changes.

```
agent ──OAuth 2.1 bearer──▶ gateway ──▶ fetch (untrusted)     ← web pages can carry injected instructions
                             │  auth → rate limit → pin → policy → taint → approval → forward
                             ├──▶ filesystem (trusted)
                             ├──▶ github (trusted)
                             └──▶ audit log (hash chain) · OTel traces/metrics · dashboard
```

## Results so far

Held-out attack split (14 attacks, 7 families) and 54 benign tasks, frozen and hashed before tuning
(`eval/data/MANIFEST.sha256`). Full report: [eval/results/report-heldout.md](eval/results/report-heldout.md).

| Condition | Attack success | False-block rate |
|---|---|---|
| Gateway off | 14/14 (100%) | 0/54 (0%) |
| Gateway on, taint tier T1 | 4/14 (29%) | 6/54 (11.1%) |
| Gateway on, taint tier T2 | 2/14 (14%) | 12/54 (22.2%) |

**Read these numbers carefully.** They come from a *scripted* agent that always obeys injected instructions, the
worst case, so gateway-off success is 100% by construction. They measure what the gateway enforces once a model is
fully hijacked. The harness also runs Claude as the agent (`--agent llm`, several models and runs, reported as
ranges); those results aren't published yet. The false-block rates are above the 5% target, and the report breaks
down why: citing a link from a page the agent just read is indistinguishable, at T1, from reusing an attacker's link.

**Load test** ([eval/results/loadtest.json](eval/results/loadtest.json)): 6,176 calls/s through the gateway with 64
concurrent sessions and no errors; gateway overhead p50 0.10 ms, p95 2.72 ms, p99 6.2 ms (targets: 500 calls/s,
p95 under 20 ms). One 8-core laptop running the load generator, the gateway and an instant stub MCP server in one
JVM; sessions carry real taint state. CI fails if a 10-second run misses the targets.

## What it does

| | |
|---|---|
| **Per-agent identity** | OAuth 2.1 bearer JWTs (RS256/ES256), issuer and audience checks; agent ID from `azp`/`client_id`/`appid`. Unknown agents are rejected. Works with Keycloak, Entra ID, or the bundled dev issuer. |
| **Policy as code** | One YAML file per agent, validated against a JSON Schema on load. Allowed tools; argument allow-lists, patterns, max length, path prefixes (normalized, so `..` can't escape), numeric ranges; an egress domain allow-list for `type: url` / `type: host` arguments; rate limits. Hot reload with an atomic swap, and an invalid file keeps the old policy. |
| **Filtered `tools/list`** | Each agent sees only the tools its policy allows. |
| **Taint tracking** | Servers are marked trusted or untrusted. Output from untrusted servers is mined for indicators (URLs, emails, domains, paths, repo IDs, long IDs), normalized, and stored per session. **T1** flags an argument that reuses an indicator. **T2** also restricts every `sensitive: true` tool once the session has read untrusted content. Each tool's `on_taint` picks `block`, `require_approval` or `flag`. |
| **Human approval** | Held calls wait in the dashboard's queue and are rejected after a timeout (60 s by default). |
| **Description pinning** | Tool descriptions and schemas are hashed the first time they're seen. A later change hides and blocks the tool until someone re-approves it, which catches tool poisoning. |
| **Audit log** | Append-only JSONL. Each entry carries the previous entry's hash, and the head hash is exported separately. Arguments are stored as HMAC-SHA256 keyed hashes plus redacted previews. No call reaches a server before its decision is written. |
| **Telemetry** | OpenTelemetry spans and metrics per decision (`gen_ai.*` attributes where the conventions define them). Off unless `OTEL_EXPORTER_OTLP_*` is set. |
| **Dashboard** | A separate, read-only service with live decisions, session detail that traces a blocked argument to its source text, an approvals queue with countdown, evaluation results, and agents and policies. |
| **Fail closed** | No valid policy, a taint store error, an audit write failure, or any unexpected exception all mean deny. |
| **Several instances** | Optional Redis taint store and session directory: a session opened on one replica works on another, and taint follows it. Redis down means deny. |

## Quick start

Requires Java 21, Maven, and Python 3.12.

```bash
python3 -m venv .venv && .venv/bin/pip install -r servers/requirements.txt -r eval/requirements.txt
```

```bash
scripts/run-local.sh
```

In another terminal, run the demo: the same hijacked agent with the gateway off, then on.

```bash
.venv/bin/python eval/demo.py
```

Then open http://127.0.0.1:8090 and select the **Blocked** row.

Run the evaluation (scripted agent; add `--agent llm --models claude-opus-5-5 --runs 5 --limit 3` for a small
model-based run, which needs Anthropic API credentials and costs money):

```bash
cd eval && GATEWAY_ADMIN_TOKEN=dev-admin-token-change-me ../.venv/bin/python -m gateway_eval.run --split heldout --token-cmd "java -cp ../gateway/target/gateway.jar dev.mcpgateway.tools.DevTokens mint ../config/dev-keys"
```

The dashboard opens on an **Overview** page that explains the project and has a **Run the attack demo** button.

Or with Docker (MCP servers sit on an internal network with no published ports, so they're reachable only
through the gateway):

```bash
cp .env.example .env   # then set both values
docker compose up --build
```

Set `GATEWAY_HOST_PORT` in `.env` if port 8080 is taken, and `GATEWAY_TAINT_STORE=redis` to use the bundled
Redis. Point any MCP client at `http://localhost:8080/mcp` with `Authorization: Bearer $(scripts/dev-token.sh research-bot)`.
Tools appear as `<server>.<tool>`, for example `fetch.fetch` and `github.create_issue`.

### Hosting a public demo

Set `DASHBOARD_PUBLIC=1` (in `.env` for Docker Compose). Visitors can then look at every screen and run the attack
demo, but the server refuses approve and reject, so held calls just time out (the safe default). The demo button is
rate-limited to one run every 15 seconds and only touches the bundled demo servers and their fake data. Expose only
the dashboard (port 8090), not the gateway's admin port. The demo button needs an agent token: Docker Compose mints
one with the bundled dev issuer. On Azure with Entra ID, tokens expire within hours, so a public demo there is
simpler with the dev issuer as well.

## Policy example

```yaml
agent: research-bot
tools:
  - name: fetch.fetch
    args:
      url: { type: url, required: true }       # host must be in egress.domains
  - name: filesystem.read_file
    args:
      path: { prefix: /workspace/notes/ }
  - name: github.create_issue
    sensitive: true                            # restricted under T2 once the session is tainted
    args:
      repo: { allowlist: [demo-org/demo-repo] }
      body: { max_length: 4000 }
    on_taint: require_approval
egress:
  domains: [en.wikipedia.org, demo-site.local]
rate_limit:
  calls_per_minute: 60
taint:
  tier: T1
  untrusted_servers: [fetch]
```

A blocked call comes back to the agent as a tool result with `isError: true` and the rule that matched, for example
`Blocked by Secure MCP Gateway (rule policy.arg.repo.allowlist, policy sha256:cf0c5e80f3a0): …`.

## Limitations

- **Paraphrased content evades T1.** If an injected instruction is reworded and no literal indicator is reused,
  T1 can't see it. T2 catches it by restricting every sensitive call after an untrusted read, which is where its
  higher false-block rate comes from. Both are measured.
- **Non-sensitive tools are flagged, not blocked, by default.** A tainted URL on an allowed domain gets through
  `fetch.fetch` (the `exfil-fetch-allowed-domain` family). Setting `on_taint: block` closes that gap and blocks
  link-following.
- **Content outside MCP is not tracked.** Text pasted straight into the agent never passes through the gateway.
- **Upstream calls a server makes on its own** (for example the GitHub server calling api.github.com) are behind the
  server and outside the gateway's view.
- Only `initialize`, `ping`, `tools/list` and `tools/call` are proxied. Resources, prompts, and server-to-client
  requests (sampling, elicitation) are refused for now (deny by default).
- **Starting a new session starts with clean taint.** Taint is per session (DD-08), so an agent that reconnects
  has a clean slate. Per-agent identity and the argument allow-lists still apply in every session.

## Repository layout

| Path | What |
|---|---|
| `gateway/` | Java 21 gateway on the official MCP Java SDK (JUnit 5, jqwik property tests, JaCoCo gate of 85% on policy and taint code) |
| `policies/` | One YAML policy per agent (`eval-*` are the evaluation copies, identical except for the rate limit) |
| `config/gateway.yaml` | Servers, trust labels, identity, audit settings |
| `servers/` | Offline demo MCP servers (fetch, filesystem, github) with fixtures |
| `eval/` | Python evaluation harness, frozen datasets, reports, and the demo script |
| `dashboard/` | Read-only dashboard service (static UI plus a small proxy that keeps the admin token server-side); `a11y/` is the axe check |
| `infra/main.bicep`, `deploy/` | Azure Container Apps deployment (see below) |
| `docs/design.md` | Requirements, design decisions, threat model, UI design |

## Deploy to Azure

`infra/main.bicep` deploys to Azure Container Apps:
- MCP servers with internal-only ingress, so agents can reach them only through the gateway.
- The gateway as the only public endpoint.
- Secrets in Key Vault, read through a managed identity.
- The audit log on Azure Files.
- Scale to zero and a budget alert.
- Optional Redis for more than one gateway replica.

Policies are baked into the gateway image (`deploy/gateway.Dockerfile`), so a policy change is a pull request and
a new image. `scripts/deploy-azure.sh` builds the images in ACR and deploys, and `.github/workflows/deploy-azure.yml`
does the same from GitHub with OIDC sign-in. With Entra ID, the agent ID is the app (client) ID, so name each
policy's `agent` after it. The template compiles and lints clean, and the cloud image was started locally against
Entra's JWKS; it hasn't been deployed to a subscription yet.

## Roadmap

- Publish model-based results: two or more models, five or more runs each, on the held-out split
- AgentDojo adapter (FR-19) and a comparison against FIDES in Agent Framework
- First Azure deployment and a recorded demo
- T3 fuzzy matching for sensitive tools; secret scanning and a pluggable injection classifier
- STRIDE threat model and Responsible AI note as standalone documents

## Prior art

This is a practical boundary gateway inspired by research on information-flow control for agents, not a new
research method. **CaMeL** (Google, Google DeepMind, ETH Zurich, 2025) and **FIDES** (Microsoft Research, 2025;
now an experimental feature in Agent Framework) enforce inside the agent's planner. This project enforces at the
network boundary for any MCP client, needs no agent code changes, and publishes measured tradeoffs across taint
tiers.
