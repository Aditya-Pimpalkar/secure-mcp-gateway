# Secure MCP Gateway: requirements and design

This is the public design document: product requirements, design decisions, threat model and UI design. Each
requirement lists what's implemented in this repository today.

## 1. Product requirements

The product is a deny-by-default gateway. An agent can call only the tools its policy allows, with only the
arguments its policy allows, and calls that reuse untrusted content face stricter rules or human approval.

### 1.1 Personas

| Persona | Goal | Pain today |
|---|---|---|
| Platform engineer | Let teams deploy agents without a security review per agent | Every agent shares one broad token; no audit trail |
| Security engineer | Prove agents can't be hijacked into exfiltrating data | No way to test or measure injection resistance |
| Agent developer | Connect an agent to MCP servers quickly | Security rules slow them down or break tasks |
| Evaluator | Judge in minutes whether the gateway works | Most agent-security tools publish no measured results |

### 1.2 User stories

- As a platform engineer, I give each agent its own identity and a policy file, so a compromised agent can reach only its own tools.
- As a platform engineer, I see every allowed, blocked and pending tool call with its reason, so I can debug and audit.
- As a security engineer, I mark which MCP servers return untrusted content, so the gateway tightens policy after an agent reads it.
- As a security engineer, I run one command that attacks the gateway and reports attack success and false blocks.
- As a security engineer, I get alerted when an MCP server silently changes a tool description.
- As an agent developer, I point my agent at the gateway URL instead of the server URL, with no code changes.
- As an agent developer, I see why a call was blocked and which policy rule to change.
- As an approver, I approve or reject a risky call from the dashboard, and it times out to rejected.
- As an evaluator, I watch the same attack succeed without the gateway and fail with it.

### 1.3 Functional requirements

P0 is required for the first release, P1 for the next milestone, P2 is optional.

| ID | Requirement | Pri | Status |
|---|---|---|---|
| FR-01 | Proxy MCP over Streamable HTTP: initialize, tools/list, tools/call; preserve streaming and errors | P0 | Done. Aggregates servers as `<server>.<tool>`; relays upstream SSE notifications |
| FR-02 | OAuth 2.1 bearer tokens; agent ID from claims; reject unknown agents | P0 | Done. JWKS URL or file; RFC 9728 resource metadata |
| FR-03 | YAML policy per agent: tools, argument constraints, egress allow-list, sensitive flag, approval rules; deny by default; validated on load | P0 | Done. JSON Schema plus semantic checks |
| FR-04 | Filter tools/list per agent | P0 | Done |
| FR-05 | Append-only audit log: agent, tool, decision, rule, policy version, taint evidence; secrets redacted; HMAC argument hashes | P0 | Done. Hash-chained; written before forwarding |
| FR-06 | Trust labels per server; untrusted outputs recorded in a per-session taint store | P0 | Done. In memory, or Redis for several instances |
| FR-07 | T1: extract and normalize indicators from untrusted output; flag later arguments containing them | P0 | Done |
| FR-08 | T2: once tainted, `sensitive: true` tools follow `on_taint` (default block) | P0 | Done |
| FR-09 | T3: fuzzy matching for sensitive tools | P2 | Done. Instead of T2's blanket rule, a sensitive call is tainted when an argument reuses untrusted wording (half or more of its three-word phrases, also decoded) or a look-alike of an untrusted domain, URL or ID (folded look-alike characters, or one edit per 8 characters). Same attack results as T1 and T2 on all three sets, and half T2's wrong blocks (6/54 vs 12/54). Designed after the sets existed, so not a held-out result |
| FR-28 | Field-level trust for structured output (`untrusted_fields`) | P2 | Done: see DD-22. On AgentDojo banking, blocked calls in normal tasks fell from 10 to 3 with attacks still at 0/16 (a development result: the setting was chosen after the first run). Held-out slack run: see FR-19 |
| FR-10 | Evaluation harness: dev and held-out attack sets, 50+ benign tasks, JSON plus Markdown report | P0 | Done: scripted agent, and a Claude agent across models and runs (ranges); model results not yet published |
| FR-11 | Human approval via dashboard or API; reject after timeout (60 s) | P1 | Done |
| FR-12 | Tool-description pinning; block or alert on change | P1 | Done |
| FR-13 | OpenTelemetry traces and metrics per decision | P0 | Done |
| FR-14 | Dashboard: live decisions, session taint view, evaluation results, approvals | P1 | Done |
| FR-15 | One-command deployment; one identity per agent | P1 | Done. Docker Compose; Azure Container Apps deployed as a free-tier public demo (Container Apps free grant only); paid pieces (ACR, Key Vault, Azure Files, Log Analytics, Redis) behind flags |
| FR-16 | Secret scanning on outputs; pluggable injection classifier | P2 | Done. Per policy `outputs.secrets` and `outputs.injection`: off, flag (default), redact or block. A flagged secret becomes private data, so it can't leave through a sink. Classifiers: built-in patterns (default), an HTTP model endpoint, or none; fail open by default, `fail: closed` to withhold. The pattern classifier flags 26/49 attack pages and 0/5 normal pages |
| FR-17 | Per-agent rate limits | P1 | Done |
| FR-18 | Policy hot reload with atomic swap; keep old policy on failure | P1 | Done |
| FR-19 | AgentDojo adapter | P1 | Done: `eval/agentdojo_bench` serves a suite's tools as MCP servers behind the gateway (third-party content on an untrusted server). Run on a local model only (qwen3 4B, banking suite, 16 normal tasks plus 16 attacked): attacks that succeeded went from 7/16 to 0/16 with T3; normal tasks done 8/16 to 7/16 (two broken: both copy data from an untrusted file). With `untrusted_fields: [subject]` (FR-28): still 0/16, and blocked calls in normal tasks fell from 10 to 3. Held-out slack suite (21 + 21, settings fixed before the run): attacks 12/21 to 8/21, normal tasks done 12/21 to 7/21 with 13 blocked calls. All 8 attacks came through channel names, which the policy marked trusted (`get_channels`); the blocks were tasks that act on third-party content and belong on approval. After the fix (development results): 0/21 attacks with blocks; with approval answered by a simulated reviewer (DD-23), 0/21 attacks and normal tasks back to 12/21 with nothing blocked, for 17 approval requests in 9 tasks. Hosted-model results not published |
| FR-20 | Confidentiality: output of `confidential_sources` may not reach `sink: true` tools, as written or URL/base64/hex-encoded; `on_leak` per tool | P1 | Done. Held-out v2 frozen first: 15/17 attacks succeeded at T1 before, 0/17 after, with 0/12 normal tasks blocked |
| FR-21 | Shadow mode (log, don't block) and a `policy test` command for CI | P1 | Done. `mode: shadow` forwards and logs `Shadowed`; `scripts/policy-test.sh` runs scripted scenarios per policy in CI |
| FR-22 | Helpful refusals: a block says what is allowed instead; measured by benign completion | P1 | Done (`refusals: helpful` by default, `minimal` to turn off). Effect on benign completion needs the model-based run; the scripted agent does not read hints |
| FR-23 | Resources and prompts: proxy with taint on resource reads, or keep refused and list in the threat model | P1 | Done, first option: `resources` (server, `uri_prefix`, `confidential`) and `prompts` (`<server>.<prompt>`) in the policy, deny by default. Reads from untrusted servers taint the session; confidential resources are private data; outputs are scanned like tool results. `..` in a URI is refused. Subscriptions and server-to-client requests stay refused |
| FR-24 | Harder attacks in the held-out sets: encodings, look-alikes, split instructions; publish what gets through | P1 | Done in held-out v2 (base64, hex, look-alike domain, split instructions, encoded titles): 15/17 got through T1 before FR-20, 0/17 after |
| FR-25 | One head-to-head comparison on the same suite (Invariant's open-source guardrails) | P2 | Done: Invariant's analyzer (run locally) with two policies written for the comparison. Flow rules: 0 attacks through, 18/54 and 9/12 normal tasks wrongly blocked. Content rules: 2/14, 2/14 and 9/17 attacks through, 8/54 wrongly blocked |
| FR-26 | First-sight pattern scanning of tool descriptions | P2 | Done. A new tool whose description or argument descriptions read like instructions is quarantined (hidden and blocked) until an operator approves it; `scanning.descriptions: alert` only records it |
| FR-27 | Policy playground: edit an agent's rules in the dashboard and see which scripted attacks and normal tasks change, as a dry run; saving only when enabled locally | P1 | Done. Same decision code as the gateway; 10 built-in scenarios; regex time budget for visitor-written patterns |

### 1.4 Non-functional requirements

| Area | Requirement |
|---|---|
| Performance | Added latency under 20 ms p95 per tool call; 500+ calls per second on one small instance (measured: p95 2.7 ms, 6,176 calls/s; enforced in CI) |
| Reliability | Fail closed: if policy can't load or the taint store is down, calls are denied |
| Security | No secrets in the repo; least-privilege identities; STRIDE threat model maintained |
| Privacy | Keyed (HMAC) argument hashes plus redacted previews; key from the environment or a vault; no third-party telemetry by default |
| Accessibility | Dashboard meets WCAG 2.2 AA: keyboard navigation, screen-reader labels, no color-only status (axe check in CI, light and dark) |
| Portability | Core uses only MCP, OAuth 2.1, OpenTelemetry and YAML; cloud services sit behind adapters |
| Testability | 85%+ coverage of policy and taint code (enforced by JaCoCo); property-based tests for indicator normalization |

### 1.5 Out of scope

Model-side routing, token budgets and failover; a visual policy editor; multi-tenant billing; content that
reaches the agent outside MCP.

## 2. Design

The core design is a fail-closed reverse proxy for MCP. Every tool call passes authentication, policy and taint
checks in a fixed order, and any failure means deny.

### 2.1 Decision pipeline

```
request ─▶ authenticate (JWT) ─▶ agent has a policy? ─▶ session belongs to agent?
        ─▶ rate limit ─▶ server known, description pin intact? ─▶ policy (tool, args, egress)
        ─▶ private data: sink carries a confidential source's content? ─▶ on_leak (block / approval / flag)
        ─▶ taint check ─┬─ clean ───────────────────────────────▶ audit ─▶ forward
                        └─ tainted ─▶ on_taint: block ─▶ deny
                                      on_taint: require_approval ─▶ hold ─▶ approve ─▶ audit ─▶ forward
                                                                         └ reject / timeout ─▶ deny
                                      on_taint: flag ─▶ audit (Tainted) ─▶ forward
forward ─▶ response from untrusted server? ─▶ extract indicators into the session's taint store
        ─▶ response from a confidential source? ─▶ remember its indicators and six-word fingerprints
```

The middle of this pipeline (policy, private data, taint, approval) is one I/O-free class, `CallDecider`. The live
gateway, the policy playground and `policy test` all call it, so a simulated decision is the gateway's decision.
In shadow mode (`mode: shadow`) the gateway runs the same pipeline, records what it would have blocked or held as
`Shadowed`, asks nobody for approval, and forwards the call. Refusals carry a "What you can do" line built from
the policy (allowed tools, values, hosts or path prefix; where a tainted value came from).

"Tainted" means a T1 indicator appears in an argument or, under T2, the session is tainted and the tool is
sensitive. When the policy denies a call, taint evidence is still computed and attached to the record, so a
reviewer sees both the rule and where the value came from.

Two refinements came out of evaluation:

- Indicators that the agent itself supplied in the call (for example the URL it fetched) are not recorded as taint
  from that call's output.
- An argument value that passed an explicit `allowlist` is not taint-matched. It was chosen from operator-approved
  values, so it can't carry attacker data, and matching it only flagged pages that mentioned the team's own repo.
  Domains in `egress.domains` are likewise not matched as bare domains (full URLs still are).

### 2.2 Decision log

| ID | Decision | Alternatives | Rationale |
|---|---|---|---|
| DD-01 | Govern the tool side only | Also route and budget model calls | Mature tools already do model routing; taint tracking needs only tool outputs and the next tool call |
| DD-02 | Java 21 gateway on the official MCP Java SDK; JUnit 5, jqwik; Python harness | C#, Go, TypeScript, Python | Official SDK; virtual threads suit many concurrent streaming connections; the benchmark ecosystem is Python |
| DD-03 | Standalone reverse proxy | SDK middleware inside the agent | Works with any client and can't be skipped by agent code. Cost: one extra hop, and servers must be reachable only through the gateway |
| DD-04 | YAML policy, JSON Schema validation, small built-in evaluator | OPA/Rego, Cedar | Readable in a README and easy to unit-test; an OPA adapter can come later |
| DD-05 | Deny by default; fail closed | Allow by default with block-lists | A missing rule, bad file or down store must never grant access |
| DD-06 | One OAuth 2.1 identity per agent; Keycloak or the dev issuer locally | One shared API key | Limits damage from a compromised agent |
| DD-07 | Taint at the tool boundary using extracted indicators, in tiers | Planner-level information-flow control (CaMeL, FIDES) | Practical and measurable on any MCP server. Paraphrase evades T1; T2 trades usability for coverage; both measured |
| DD-08 | Taint store keyed by session, in memory with TTL; Redis for several instances | Database tables | Hot path; data is short-lived |
| DD-09 | Append-only, hash-chained audit log with exported head hash | Plain log lines | Tamper-evident at little cost |
| DD-10 | OpenTelemetry for traces and metrics | Vendor SDK | Portable |
| DD-11 | Evaluation splits frozen and hashed; held-out reported separately | One set for tuning and reporting | Prevents grading your own homework |
| DD-12 | Asynchronous approval with a 60-second timeout that rejects | Block outright; approve synchronously | Keeps risky but legitimate work possible while defaulting to safe |
| DD-13 | Pin tool descriptions by hash | Trust descriptions as served | Defends against tool poisoning |
| DD-14 | Dashboard is a separate service; in a shared deployment policies change through Git, and the playground only simulates | Policy editing in the UI | Smaller attack surface; policy changes get review and history. Saving from the playground exists for local use only (`GATEWAY_POLICY_EDITS=1` on the gateway, refused by the dashboard in public mode) |
| DD-15 | Private networking for MCP servers (compose internal network; Container Apps private ingress) | Public servers | Servers reachable only via the gateway |
| DD-18 | Public demo on the free tier: public GHCR images, Container Apps secrets, no storage or logs, scale to zero, polling paused when idle | ACR, Key Vault, Azure Files, Log Analytics | A portfolio demo should cost nothing to keep up. The audit log on local disk resets on scale-down; that is acceptable for fake demo data and documented |
| DD-16 | One decision core shared by the gateway, the playground and `policy test` | A separate simulator | A simulator that reimplements the rules drifts from them; sharing the code makes playground results trustworthy |
| DD-19 | T3 compares wording and look-alikes only for sensitive tools | Fuzzy matching on every call; an ML similarity model | Fuzzy checks cost more and misfire more than exact indicators, so they run only where a mistake is expensive. Three-word phrases catch copied instructions without matching common two-word pairs |
| DD-20 | Output scanning flags by default; the classifier fails open | Redact or block by default; fail closed | Withholding output breaks honest work, and a pattern classifier is easy to evade, so it is a signal for the audit log, not the defence. Policies that need it can block, and `fail: closed` withholds output when the classifier is down |
| DD-21 | Resource reads go back to the server that listed the URI | Prefix the URI with the server name | URIs are meaningful to clients (file://, https://); rewriting them breaks clients. The gateway remembers which server listed each URI and otherwise needs exactly one allowed server whose prefix covers it |
| DD-22 | Field-level trust is subtractive and needs `structuredContent` | Trust the fields the policy names; or parse the text | Everything stays untrusted unless a value appears only in the fields a third party did not write. An attacker who repeats a value in a free-text field, or adds text missing from the structured content, gains nothing. Residual risk, stated in the README: a third party who controls a structured field gets that value trusted. Someone who sends the user money is the sender, so "refund whoever sent this" in the subject, with no account number in it, is not caught. Use it only where the named fields are the only free text, and keep money-moving tools on approval |
| DD-23 | AgentDojo approval mode uses a simulated reviewer through the admin API | Count approvals as blocks; approve all; let the runner decide from whether the task is attacked | The reviewer sees only what a person would see on the approval card (the call and the source excerpt) and rejects when the excerpt contains text AgentDojo injected (any 30-character run), so it doesn't know whether the task is attacked. It's an optimistic model of a person (it never misses an injection, and never approves one anyway), so its results are reported as an upper bound, next to `on_taint: block` as the lower bound, with the number of approvals asked |
| DD-17 | Helpful refusals name the allowed values | Rule ID only | An honest agent can correct itself instead of giving up. Cost: an injected agent also learns the allow-lists. Accepted, because the allow-lists, taint and private-data checks still hold whatever it learns; `refusals: minimal` turns hints off. Hints never suggest rewording private content |

Implementation choices not in the original log:

- **JSON-RPC-level proxy.** The gateway parses MCP messages itself and uses the SDK's schema constants; the SDK
  client is used in integration tests to prove protocol compatibility. A proxy has to see and rewrite raw messages
  (tool names, ids), which the SDK's high-level server and client APIs hide.
- **One aggregated endpoint.** All servers are exposed as one MCP server with tools named `<server>.<tool>`. A single
  client session is then a single taint session across servers, which is what taint tracking needs.
- **Blocked calls are tool results with `isError: true`**, not JSON-RPC errors, so the agent's model can read the
  rule and explain it.
- **Jetty behind the JDK HttpServer API.** The handlers use `com.sun.net.httpserver`, and Jetty's SPI
  (`jetty-http-spi`) supplies the server. The JDK's built-in server topped out near 400 calls/s in the load test;
  Jetty, with no handler changes, reached about 6,000.
- **No blocking I/O under `synchronized`.** On Java 21 a virtual thread that blocks inside a monitor pins its
  carrier thread. Opening upstream sessions under `synchronized` deadlocked the gateway under load once every
  carrier was pinned. Upstream session setup uses a `ReentrantLock`, and the audit log uses group commit (one
  writer thread, one flush per batch). Callers still return only after their entry is written.
- **Confidentiality next to integrity (FR-20).** Integrity taint asks whether an untrusted page steered a call.
  Confidentiality asks whether a call would carry private data out. The demo exposed the gap: private notes posted
  to the *allowed* repo passed, because the repo was allowed and the notes came from a trusted file. Private sources
  are remembered as indicators plus fingerprints of six-word runs, so a copy is recognised without storing the text.
  Sinks are checked as written and after URL, base64 and hex decoding. Evidence is capped (three runs per argument)
  so the audit log doesn't become a copy of the private data. Summaries are out of scope for this deterministic
  check.
- **Shared state for several instances.** With `taint.store: redis`, both the taint store and a session directory
  live in Redis. Any replica can serve any session without sticky routing, and upstream MCP sessions open lazily
  on whichever replica needs them.

### 2.3 Threat model (STRIDE summary)

| Threat | Example | Control |
|---|---|---|
| Spoofing | An agent uses another agent's identity | Per-agent tokens, audience and issuer checks; sessions bound to the agent that opened them |
| Tampering | A server ships, or later changes, a tool description that injects instructions | First-sight description scan, then description pinning |
| Repudiation | No record of who ran a harmful call | Hash-chained audit log, written before forwarding |
| Information disclosure | Injected text makes the agent post private data (or a credential it read) to an outside repo, or to an allowed one, or into a URL | Egress allow-list, argument allow-lists, confidentiality rule on sinks (secrets in any output count as private), taint tiers, approval |
| Denial of service | An agent loops on expensive tool calls | Per-agent rate limits; request size cap |
| Elevation of privilege | Agent calls a tool outside its role | Deny by default; filtered tools/list; unproxied methods refused |

Known gaps, stated plainly: content that reaches the agent outside MCP is not tracked. T1 misses paraphrased
instructions; T3 catches reused wording but not a full paraphrase. The confidentiality rule misses private data
retold in the agent's own words. The injection classifier and description scan are pattern-based and easy to
reword around. Resource subscriptions and server-to-client requests are refused rather than inspected.

## 3. UI design

The dashboard answers one question per screen. Its writes are approval verdicts and, locally, saving a policy
from the playground.

| Screen | Question | Key elements |
|---|---|---|
| Live decisions | What is the gateway doing right now? | Counters (allowed, blocked, pending, p95 overhead); live feed; filter by agent, tool, decision; pause |
| Session detail | Why was this call blocked? | Rule, policy version, arguments; the matching indicator underlined in both the argument and the untrusted source, labeled with the same ID; timeline |
| Approvals | What needs a human now? | Held calls with a countdown to auto-reject; approve and reject with a reason |
| Evaluation | Does it work, and at what cost? | Attack success and false-block rate per condition; held-out and dev shown separately; data table toggle |
| Agents and policies | Who can do what? | Agent, allowed tools, taint tier, egress, rate limit, policy file and version; servers and trust; pin drift |
| Policy playground | What would changing a rule break? | Form per tool (allowed, sensitive, sends data out, returns private data, argument limits) and per agent (mode, tier, websites); ten scenarios run on every change; saved rules vs draft side by side, changed rows highlighted; steps with the rule, the hint and the evidence; generated YAML; Save only locally |

Accessibility: status is icon plus text, never color alone; every action works from the keyboard with a visible
focus ring; the live feed announces politely and can be paused; the approval countdown is announced at 30 s and
10 s; charts have a data table. Untrusted content is always rendered as text, never as HTML.
