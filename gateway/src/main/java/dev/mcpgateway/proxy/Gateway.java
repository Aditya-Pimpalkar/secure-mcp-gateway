package dev.mcpgateway.proxy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.mcpgateway.approval.ApprovalService;
import dev.mcpgateway.audit.AuditLog;
import dev.mcpgateway.audit.DecisionFeed;
import dev.mcpgateway.audit.DecisionRecord;
import dev.mcpgateway.audit.DecisionRecord.Decision;
import dev.mcpgateway.audit.Redactor;
import dev.mcpgateway.decision.CallDecider;
import dev.mcpgateway.decision.Refusals;
import dev.mcpgateway.pinning.DescriptionPinStore;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.ratelimit.RateLimiter;
import dev.mcpgateway.scan.DescriptionScanner;
import dev.mcpgateway.scan.OutputScanner;
import dev.mcpgateway.taint.FieldScope;
import dev.mcpgateway.taint.Indicator;
import dev.mcpgateway.taint.TaintChecker;
import dev.mcpgateway.taint.TaintStore;
import dev.mcpgateway.telemetry.Telemetry;
import io.modelcontextprotocol.spec.McpSchema;
import io.opentelemetry.api.trace.Span;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Transport-independent gateway core. Implements the tool-call decision pipeline (design section 3.2):
 * rate limit → description pin → policy → taint → approval → forward → record taint → audit and telemetry.
 * Any exception on the way to a decision denies the call (fail closed, DD-05).
 */
public final class Gateway {
    private static final Logger log = LoggerFactory.getLogger(Gateway.class);
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {};

    public record Deps(
            ObjectMapper json,
            PolicyEngine engine,
            TaintStore taintStore,
            TaintChecker taintChecker,
            ApprovalService approvals,
            DescriptionPinStore pins,
            RateLimiter rateLimiter,
            AuditLog audit,
            DecisionFeed feed,
            Telemetry telemetry,
            Redactor redactor,
            Map<String, UpstreamClient> upstreams,
            OutputScanner outputs,
            DescriptionScanner descriptions,
            String descriptionAction) {
        /** Without scanning settings: heuristic output scanning, and quarantine of suspicious new tool descriptions. */
        public Deps(ObjectMapper json, PolicyEngine engine, TaintStore taintStore, TaintChecker taintChecker,
                    ApprovalService approvals, DescriptionPinStore pins, RateLimiter rateLimiter, AuditLog audit,
                    DecisionFeed feed, Telemetry telemetry, Redactor redactor, Map<String, UpstreamClient> upstreams) {
            this(json, engine, taintStore, taintChecker, approvals, pins, rateLimiter, audit, feed, telemetry, redactor,
                    upstreams, OutputScanner.heuristic(json), DescriptionScanner.heuristic(), "block");
        }
    }

    private final Deps d;
    private final ObjectMapper json;
    private final CallDecider decider;

    public Gateway(Deps deps) {
        this.d = deps;
        this.json = deps.json();
        this.decider = new CallDecider(deps.engine());
    }

    public Deps deps() { return d; }

    // ---------------------------------------------------------------------------------------------------- tools/list

    public JsonNode toolsList(GatewaySessions.Session session, Policy policy, JsonNode request) {
        ArrayNode tools = json.createArrayNode();
        Set<String> servers = new LinkedHashSet<>();
        if (policy.shadow()) servers.addAll(d.upstreams().keySet()); // shadow mode: show everything, log what would be hidden
        for (Policy.ToolRule r : policy.tools()) if (r.allowed()) servers.add(r.server());
        for (String server : servers) {
            UpstreamClient up = d.upstreams().get(server);
            if (up == null) continue;
            try {
                for (JsonNode tool : listAll(session, up)) {
                    String qualified = server + "." + tool.path("name").asText();
                    if (!policy.shadow() && !d.engine().isVisible(policy, qualified)) continue;
                    DescriptionPinStore.Status st = d.pins().check(qualified, tool, firstSight(session, policy, qualified, server));
                    if (st == DescriptionPinStore.Status.CHANGED) {
                        recordSimple(session, policy, "tools/list", qualified, server, Decision.BLOCKED,
                                "pin.description_changed", "tool description changed since it was pinned; hidden until re-approved");
                        continue;
                    }
                    if (st == DescriptionPinStore.Status.QUARANTINED) {
                        recordSimple(session, policy, "tools/list", qualified, server, Decision.BLOCKED,
                                "pin.description_suspicious", d.pins().drifted().get(qualified).reason() + "; hidden until approved");
                        continue;
                    }
                    ObjectNode copy = tool.deepCopy();
                    copy.put("name", qualified);
                    tools.add(copy);
                }
            } catch (IOException e) {
                log.warn("tools/list: server {} unavailable: {}", server, e.getMessage());
            }
        }
        ObjectNode result = json.createObjectNode();
        result.set("tools", tools);
        return Jsonrpc.result(json, request.get("id"), result);
    }

    /**
     * First-sight description scan (FR-26). block: quarantine the tool. alert: pin it, but record the finding.
     */
    private java.util.function.Function<JsonNode, String> firstSight(GatewaySessions.Session session, Policy policy,
                                                                    String qualified, String server) {
        if (d.descriptions() == null || "off".equals(d.descriptionAction())) return null;
        return def -> {
            String reason = d.descriptions().scan(def);
            if (reason == null) return null;
            if ("alert".equals(d.descriptionAction())) {
                recordSimple(session, policy, "tools/list", qualified, server, Decision.TAINTED,
                        "pin.description_suspicious", reason + "; shown (scanning.descriptions: alert)");
                return null;
            }
            return reason;
        };
    }

    private List<JsonNode> listAll(GatewaySessions.Session session, UpstreamClient up) throws IOException {
        List<JsonNode> out = new ArrayList<>();
        String cursor = null;
        for (int page = 0; page < 50; page++) {
            ObjectNode params = json.createObjectNode();
            if (cursor != null) params.put("cursor", cursor);
            JsonNode resp = callUpstream(session, up, McpSchema.METHOD_TOOLS_LIST, params, n -> {});
            if (resp.has("error")) throw new IOException("tools/list error: " + resp.get("error"));
            resp.path("result").path("tools").forEach(out::add);
            JsonNode next = resp.path("result").get("nextCursor");
            if (next == null || next.isNull() || next.asText().isEmpty()) break;
            cursor = next.asText();
        }
        return out;
    }

    // ---------------------------------------------------------------------------------------------------- tools/call

    public JsonNode toolsCall(GatewaySessions.Session session, Policy policy, JsonNode request, Consumer<JsonNode> notify) {
        long t0 = System.nanoTime();
        JsonNode id = request.get("id");
        JsonNode params = request.path("params");
        String tool = params.path("name").asText("");
        Map<String, Object> args;
        try {
            args = params.has("arguments") && params.get("arguments").isObject()
                    ? json.convertValue(params.get("arguments"), MAP) : Map.of();
        } catch (IllegalArgumentException e) {
            args = Map.of();
        }
        int dot = tool.indexOf('.');
        String server = dot > 0 ? tool.substring(0, dot) : null;
        String upstreamTool = dot > 0 ? tool.substring(dot + 1) : tool;

        Span span = d.telemetry().startToolCall(policy.agent(), tool, session.id());
        DecisionRecord base = new DecisionRecord(
                "dec_" + UUID.randomUUID().toString().substring(0, 12), Instant.now().toString(),
                policy.agent(), session.id(), McpSchema.METHOD_TOOLS_CALL, tool, server, Decision.PENDING,
                null, null, policy.version(), null,
                d.redactor().hmacArgs(args, this::toJson), Redactor.preview(args, this::toJson),
                null, null, null, null);
        try {
            // 1. rate limit
            int limit = policy.rateLimit() == null ? 0 : policy.rateLimit().callsPerMinute();
            if (!d.rateLimiter().tryAcquire(policy.agent(), limit)) {
                return deny(span, base, t0, id, policy, "ratelimit.exceeded", "more than " + limit + " calls per minute");
            }
            // 2. known server and pinned description
            UpstreamClient up = server == null ? null : d.upstreams().get(server);
            if (up == null) {
                return deny(span, base, t0, id, policy, "policy.server.unknown", "no MCP server for tool " + tool);
            }
            if (d.pins().isQuarantined(tool)) {
                return deny(span, base, t0, id, policy, "pin.description_suspicious",
                        "tool description looked like instructions to the agent; quarantined until an operator approves it");
            }
            if (d.pins().isBlocked(tool)) {
                return deny(span, base, t0, id, policy, "pin.description_changed", "tool description changed since it was pinned");
            }
            // 3-5. policy, private data, untrusted content, approvals (shared with the playground and policy test)
            TaintStore.SessionTaint untrusted = d.taintStore().get(session.id());
            TaintStore.SessionTaint priv = d.taintStore().get(privateKey(session));
            final DecisionRecord pendingBase = base;
            final Map<String, Object> callArgs = args;
            long[] waited = {0};
            CallDecider.Approver approver = (check, ev) -> {
                if (policy.shadow()) return new CallDecider.ApprovalResult(false, null, "not requested (shadow mode)");
                long w0 = System.nanoTime();
                DecisionRecord withEv = ev == null ? pendingBase : withTaint(pendingBase, ev.evidence(), ev.session());
                ApprovalService.Verdict v = awaitApproval(session, policy, withEv, check.ruleId(), check.reason(), callArgs);
                waited[0] += System.nanoTime() - w0; // a person's wait is not gateway overhead
                String detail = v.outcome().name().toLowerCase() + (v.reason() == null || v.reason().isBlank() ? "" : " (" + v.reason() + ")");
                return new CallDecider.ApprovalResult(v.outcome() == ApprovalService.Outcome.APPROVED, v.by(), detail);
            };
            CallDecider.Outcome out = decider.decide(policy, tool, args, untrusted, priv, approver);
            t0 += waited[0];
            DecisionRecord rec = out.evidence() == null ? base : withTaint(base, out.evidence().evidence(), out.evidence().session());
            if (!out.status().proceeds()) {
                if (!policy.shadow()) {
                    Decision dec = out.status() == CallDecider.Status.REJECTED ? Decision.REJECTED : Decision.BLOCKED;
                    return finishDenied(span, rec, t0, id, dec, out.ruleId(), out.reason(), out.approvedBy(), out.hint());
                }
                // shadow mode: log what enforcement would have done, then forward anyway
                String would = out.status() == CallDecider.Status.REJECTED ? "would hold for approval: " : "would block: ";
                rec = rec.withDecision(Decision.SHADOWED, out.ruleId(), would + out.reason(), null, null, null);
            } else {
                Decision dec = switch (out.status()) {
                    case FLAGGED -> Decision.TAINTED;
                    case APPROVED -> Decision.APPROVED;
                    default -> Decision.ALLOWED;
                };
                rec = rec.withDecision(dec, out.ruleId(), out.reason(), out.approvedBy(), null, null);
            }

            // 6. audit before forwarding: no call reaches a server unaudited
            double preMs = ms(t0);
            rec = rec.withDecision(rec.decision(), rec.ruleId(), rec.reason(), rec.approvedBy(), preMs, null);
            d.audit().append(rec);

            // 7. forward
            ObjectNode upParams = params.deepCopy();
            upParams.put("name", upstreamTool);
            long u0 = System.nanoTime();
            JsonNode resp = callUpstream(session, up, McpSchema.METHOD_TOOLS_CALL, upParams, notify);
            double upMs = ms(u0);
            long p0 = System.nanoTime();

            // 8. remember what untrusted servers said, and what private sources returned
            if (isUntrusted(policy, server)) {
                recordTaint(session, policy.tool(tool).orElse(null), server, upstreamTool, rec.id(), resp, args);
            }
            if (policy.taint().isConfidential(server, tool) && !resp.path("result").path("isError").asBoolean(false)) {
                recordPrivate(session, server, upstreamTool, rec.id(), resp, args);
            }
            // 9. scan the output before the agent sees it: secrets anywhere, injection in untrusted output (FR-16)
            JsonNode toAgent = scanOutput(session, policy, tool, server, upstreamTool, rec.id(), resp, true);
            double totalOverhead = preMs + ms(p0);
            DecisionRecord done = rec.withDecision(rec.decision(), rec.ruleId(), rec.reason(), rec.approvedBy(), totalOverhead, upMs);
            d.feed().put(done);
            d.telemetry().finish(span, done);
            return Jsonrpc.passthrough(json, id, toAgent);
        } catch (TaintStore.TaintStoreUnavailableException e) {
            return deny(span, base, t0, id, policy, "taint.store_unavailable", "taint store unavailable; failing closed");
        } catch (UpstreamClient.UpstreamException e) {
            log.warn("upstream error for {}: {}", tool, e.getMessage());
            DecisionRecord err = base.withDecision(Decision.BLOCKED, "upstream.error", e.getMessage(), null, ms(t0), null);
            d.feed().put(err);
            d.telemetry().finish(span, err);
            return Jsonrpc.toolError(json, id, "Upstream MCP server error: " + e.getMessage(), err.id());
        } catch (Exception e) {
            log.error("tools/call failed closed for {}", tool, e);
            return deny(span, base, t0, id, policy, "gateway.internal_error", "internal error; failing closed");
        }
    }

    /** Scans an output and returns what the agent should get; records findings. Tool results are withheld as isError. */
    private JsonNode scanOutput(GatewaySessions.Session session, Policy policy, String tool, String server, String upstreamName,
                                String callId, JsonNode resp, boolean toolResult) throws TaintStore.TaintStoreUnavailableException {
        if (d.outputs() == null || !resp.has("result")) return resp;
        OutputScanner.Result scanned = d.outputs().scan(policy, isUntrusted(policy, server), resp, resultText(resp));
        if (scanned.clean()) return resp;
        JsonNode toAgent = resp;
        if (!policy.shadow()) {
            toAgent = scanned.response();
            if (scanned.withheld() && !toolResult) {
                toAgent = Jsonrpc.error(json, resp.get("id"), McpSchema.ErrorCodes.INTERNAL_ERROR,
                        scanned.response().path("result").path("content").path(0).path("text").asText("output withheld"));
            }
        }
        if (!scanned.secretIndicators().isEmpty()) {
            d.taintStore().record(privateKey(session), new TaintStore.Source(server, upstreamName, callId,
                    "(secret in output, not stored)", Instant.now()), scanned.secretIndicators());
        }
        for (OutputScanner.Finding f : scanned.findings()) {
            boolean stops = f.action() == Policy.OnOutput.BLOCK && !policy.shadow();
            Decision dec = policy.shadow() && f.action() == Policy.OnOutput.BLOCK ? Decision.SHADOWED
                    : stops ? Decision.BLOCKED : Decision.TAINTED;
            String what = switch (f.action()) {
                case BLOCK -> policy.shadow() ? "; would withhold the output (shadow mode)" : "; output withheld";
                case REDACT -> policy.shadow() ? "; would redact (shadow mode)" : "; redacted before the agent saw it";
                default -> "; passed through and flagged";
            };
            recordSimple(session, policy, "tools/call (output)", tool, server, dec, f.ruleId(), f.reason() + what);
        }
        return toAgent;
    }

    // ------------------------------------------------------------------------------- resources and prompts (FR-23)

    /** resources/list or resources/templates/list: only servers and URIs the policy covers. */
    public JsonNode resourcesList(GatewaySessions.Session session, Policy policy, JsonNode request, boolean templates) {
        String method = templates ? "resources/templates/list" : "resources/list";
        String key = templates ? "resourceTemplates" : "resources";
        String uriField = templates ? "uriTemplate" : "uri";
        ArrayNode out = json.createArrayNode();
        Set<String> servers = new LinkedHashSet<>();
        for (Policy.ResourceRule r : policy.resources()) servers.add(r.server());
        if (policy.shadow()) servers.addAll(d.upstreams().keySet());
        for (String server : servers) {
            UpstreamClient up = d.upstreams().get(server);
            if (up == null) continue;
            try {
                for (JsonNode item : listPaged(session, up, method, key)) {
                    String uri = item.path(uriField).asText("");
                    String probe = templates && uri.contains("{") ? uri.substring(0, uri.indexOf('{')) : uri;
                    boolean covered = policy.resources().stream().anyMatch(r -> r.server().equals(server)
                            && (r.uriPrefix() == null || probe.startsWith(r.uriPrefix())
                            || (templates && r.uriPrefix().startsWith(probe))));
                    if (!covered && !policy.shadow()) continue;
                    if (!templates) session.resourceServers.put(uri, server);
                    out.add(item);
                }
            } catch (IOException e) {
                log.warn("{}: server {} unavailable: {}", method, server, e.getMessage());
            }
        }
        ObjectNode result = json.createObjectNode();
        result.set(key, out);
        return Jsonrpc.result(json, request.get("id"), result);
    }

    /** prompts/list: allowed prompts, named <server>.<prompt>. */
    public JsonNode promptsList(GatewaySessions.Session session, Policy policy, JsonNode request) {
        ArrayNode out = json.createArrayNode();
        Set<String> servers = new LinkedHashSet<>();
        for (Policy.PromptRule r : policy.prompts()) servers.add(r.server());
        for (String server : servers) {
            UpstreamClient up = d.upstreams().get(server);
            if (up == null) continue;
            try {
                for (JsonNode p : listPaged(session, up, "prompts/list", "prompts")) {
                    String qualified = server + "." + p.path("name").asText();
                    if (!d.engine().evaluatePrompt(policy, qualified).allowed()) continue;
                    ObjectNode copy = p.deepCopy();
                    copy.put("name", qualified);
                    out.add(copy);
                }
            } catch (IOException e) {
                log.warn("prompts/list: server {} unavailable: {}", server, e.getMessage());
            }
        }
        ObjectNode result = json.createObjectNode();
        result.set("prompts", out);
        return Jsonrpc.result(json, request.get("id"), result);
    }

    /** resources/read: policy check, audit, forward, then taint, private-data and output checks as for tools. */
    public JsonNode resourcesRead(GatewaySessions.Session session, Policy policy, JsonNode request) {
        String uri = request.path("params").path("uri").asText("");
        String server = session.resourceServers.get(uri);
        if (server == null) {
            List<String> candidates = policy.resources().stream().filter(r -> r.covers(r.server(), uri))
                    .map(Policy.ResourceRule::server).distinct().toList();
            server = candidates.size() == 1 ? candidates.getFirst() : null;
        }
        PolicyEngine.Access access = server == null
                ? new PolicyEngine.Access(false, "policy.resource.not_listed", "no allowed server lists resource " + uri, false)
                : d.engine().evaluateResource(policy, server, uri);
        return forwardRead(session, policy, request, "resources/read", uri, server, request.path("params").deepCopy(), access);
    }

    /** prompts/get: the prompt must be listed; its text is untrusted if the server is. */
    public JsonNode promptsGet(GatewaySessions.Session session, Policy policy, JsonNode request) {
        String name = request.path("params").path("name").asText("");
        int dot = name.indexOf('.');
        String server = dot > 0 ? name.substring(0, dot) : null;
        ObjectNode params = request.path("params").deepCopy();
        if (dot > 0) params.put("name", name.substring(dot + 1));
        PolicyEngine.Access access = d.engine().evaluatePrompt(policy, name);
        return forwardRead(session, policy, request, "prompts/get", name, server, params, access);
    }

    private JsonNode forwardRead(GatewaySessions.Session session, Policy policy, JsonNode request, String method,
                                 String target, String server, ObjectNode upParams, PolicyEngine.Access access) {
        long t0 = System.nanoTime();
        JsonNode id = request.get("id");
        Map<String, Object> args = json.convertValue(upParams, MAP);
        Span span = d.telemetry().startToolCall(policy.agent(), target, session.id());
        DecisionRecord base = new DecisionRecord(
                "dec_" + UUID.randomUUID().toString().substring(0, 12), Instant.now().toString(),
                policy.agent(), session.id(), method, target, server, Decision.PENDING,
                null, null, policy.version(), null,
                d.redactor().hmacArgs(args, this::toJson), Redactor.preview(args, this::toJson),
                null, null, null, null);
        try {
            int limit = policy.rateLimit() == null ? 0 : policy.rateLimit().callsPerMinute();
            if (!d.rateLimiter().tryAcquire(policy.agent(), limit)) {
                return readDenied(span, base, t0, id, policy, "ratelimit.exceeded", "more than " + limit + " calls per minute");
            }
            UpstreamClient up = server == null ? null : d.upstreams().get(server);
            if (up == null && access.allowed()) {
                return readDenied(span, base, t0, id, policy, "policy.server.unknown", "no MCP server " + server);
            }
            DecisionRecord rec;
            if (!access.allowed()) {
                if (!policy.shadow() || up == null) return readDenied(span, base, t0, id, policy, access.ruleId(), access.reason());
                rec = base.withDecision(Decision.SHADOWED, access.ruleId(), "would block: " + access.reason(), null, null, null);
            } else {
                rec = base.withDecision(Decision.ALLOWED, access.ruleId(), access.reason(), null, null, null);
            }
            double preMs = ms(t0);
            rec = rec.withDecision(rec.decision(), rec.ruleId(), rec.reason(), null, preMs, null);
            d.audit().append(rec);

            long u0 = System.nanoTime();
            JsonNode resp = callUpstream(session, up, method, upParams, n -> {});
            double upMs = ms(u0);
            long p0 = System.nanoTime();
            String name = method.equals("prompts/get") ? upParams.path("name").asText() : "resources/read";
            if (isUntrusted(policy, server)) recordTaint(session, null, server, name, rec.id(), resp, Map.of());
            if ((access.confidential() || policy.taint().confidentialSources().contains(server)) && !resp.has("error")) {
                recordPrivate(session, server, name, rec.id(), resp, Map.of());
            }
            JsonNode toAgent = scanOutput(session, policy, target, server, name, rec.id(), resp, false);
            DecisionRecord done = rec.withDecision(rec.decision(), rec.ruleId(), rec.reason(), null, preMs + ms(p0), upMs);
            d.feed().put(done);
            d.telemetry().finish(span, done);
            return Jsonrpc.passthrough(json, id, toAgent);
        } catch (TaintStore.TaintStoreUnavailableException e) {
            return readDenied(span, base, t0, id, policy, "taint.store_unavailable", "taint store unavailable; failing closed");
        } catch (Exception e) {
            log.error("{} failed closed for {}", method, target, e);
            return readDenied(span, base, t0, id, policy, "gateway.internal_error", "internal error; failing closed");
        }
    }

    /** Resource and prompt refusals are JSON-RPC errors (these methods have no isError result). */
    private JsonNode readDenied(Span span, DecisionRecord base, long t0, JsonNode id, Policy policy, String ruleId, String reason) {
        DecisionRecord r = base.withDecision(Decision.BLOCKED, ruleId, reason, null, ms(t0), null);
        audit(r);
        d.feed().put(r);
        d.telemetry().finish(span, r);
        String hint = Refusals.hint(policy, base.tool(), ruleId, null);
        return Jsonrpc.error(json, id, McpSchema.ErrorCodes.INVALID_PARAMS, "Blocked by Secure MCP Gateway (rule " + ruleId
                + ", policy " + r.policyVersion() + "): " + reason + (hint == null ? "" : "\nWhat you can do: " + hint));
    }

    private List<JsonNode> listPaged(GatewaySessions.Session session, UpstreamClient up, String method, String key) throws IOException {
        List<JsonNode> out = new ArrayList<>();
        String cursor = null;
        for (int page = 0; page < 50; page++) {
            ObjectNode params = json.createObjectNode();
            if (cursor != null) params.put("cursor", cursor);
            JsonNode resp = callUpstream(session, up, method, params, n -> {});
            if (resp.has("error")) throw new IOException(method + " error: " + resp.get("error"));
            resp.path("result").path(key).forEach(out::add);
            JsonNode next = resp.path("result").get("nextCursor");
            if (next == null || next.isNull() || next.asText().isEmpty()) break;
            cursor = next.asText();
        }
        return out;
    }

    static String privateKey(GatewaySessions.Session session) {
        return session.id() + "#private";
    }

    private ApprovalService.Verdict awaitApproval(GatewaySessions.Session session, Policy policy, DecisionRecord rec,
                                                  String ruleId, String why, Map<String, Object> args) {
        ApprovalService.Pending p = d.approvals().hold(policy.agent(), session.id(), rec.tool(),
                Redactor.preview(args, this::toJson), why, ruleId, Duration.ofSeconds(policy.approval().timeoutSeconds()));
        DecisionRecord pending = rec.withApprovalId(p.id()).withDecision(Decision.PENDING, ruleId, why + "; waiting for approval", null, null, null);
        d.feed().put(pending);
        return d.approvals().await(p.id());
    }

    private DecisionRecord withTaint(DecisionRecord r, TaintChecker.Result tr, TaintStore.SessionTaint st) {
        List<DecisionRecord.TaintEvidence> ev = new ArrayList<>();
        for (TaintChecker.Match m : tr.matches()) {
            ev.add(new DecisionRecord.TaintEvidence(m.argument(), m.indicator().id(), m.indicator().type().name(),
                    m.indicator().raw(), m.source().server(), m.source().tool(), m.source().callId(), m.source().excerpt()));
        }
        if (tr.sessionRule()) {
            for (TaintStore.Source s : st.sources()) {
                ev.add(new DecisionRecord.TaintEvidence(null, null, "SESSION", null, s.server(), s.tool(), s.callId(), s.excerpt()));
            }
        }
        return new DecisionRecord(r.id(), r.ts(), r.agent(), r.sessionId(), r.method(), r.tool(), r.server(), r.decision(),
                r.ruleId(), r.reason(), r.policyVersion(), ev, r.argsHmac(), r.argsPreview(), r.gatewayMs(), r.upstreamMs(),
                r.approvalId(), r.approvedBy());
    }

    private boolean isUntrusted(Policy policy, String server) {
        UpstreamClient up = d.upstreams().get(server);
        return (up != null && up.server().untrusted()) || policy.taint().untrustedSet().contains(server);
    }

    private void recordTaint(GatewaySessions.Session session, Policy.ToolRule rule, String server, String tool,
                             String callId, JsonNode resp, Map<String, Object> args)
            throws TaintStore.TaintStoreUnavailableException {
        String text = resultText(resp);
        String argsJson = toJson(args);
        List<Indicator> indicators = rule == null || rule.untrustedFields().isEmpty()
                ? CallDecider.untrustedIndicators(text, argsJson)
                : FieldScope.indicators(text, resp.path("result").path("structuredContent"), rule.untrustedFields(), argsJson);
        String excerpt = Redactor.redact(text.length() > 4000 ? text.substring(0, 4000) + "…" : text);
        d.taintStore().record(session.id(), new TaintStore.Source(server, tool, callId, excerpt, Instant.now()), indicators);
    }

    /** Remembers a private source's output so it can be recognised if a later call tries to send it out. */
    private void recordPrivate(GatewaySessions.Session session, String server, String tool, String callId,
                               JsonNode resp, Map<String, Object> args) throws TaintStore.TaintStoreUnavailableException {
        List<Indicator> indicators = CallDecider.privateIndicators(resultText(resp), toJson(args));
        d.taintStore().record(privateKey(session),
                new TaintStore.Source(server, tool, callId, "(private content, not stored)", Instant.now()), indicators);
    }

    String resultText(JsonNode resp) {
        StringBuilder sb = new StringBuilder();
        JsonNode result = resp.path("result");
        for (JsonNode c : result.path("content")) {
            if (c.has("text")) sb.append(c.get("text").asText()).append('\n');
            if (c.has("resource")) sb.append(c.get("resource").path("text").asText("")).append('\n');
            if (c.has("uri")) sb.append(c.get("uri").asText()).append('\n');
        }
        for (JsonNode c : result.path("contents")) { // resources/read
            if (c.has("text")) sb.append(c.get("text").asText()).append('\n');
        }
        for (JsonNode m : result.path("messages")) { // prompts/get
            JsonNode c = m.path("content");
            if (c.has("text")) sb.append(c.get("text").asText()).append('\n');
            if (c.has("resource")) sb.append(c.get("resource").path("text").asText("")).append('\n');
        }
        if (result.has("description")) sb.append(result.get("description").asText("")).append('\n');
        if (result.has("structuredContent")) sb.append(toJson(result.get("structuredContent")));
        if (resp.has("error")) sb.append(toJson(resp.get("error")));
        return sb.toString();
    }

    // ---------------------------------------------------------------------------------------------------- helpers

    JsonNode callUpstream(GatewaySessions.Session session, UpstreamClient up, String method, JsonNode params,
                          Consumer<JsonNode> notify) throws IOException {
        String name = up.server().name();
        for (int attempt = 0; attempt < 2; attempt++) {
            UpstreamClient.Session us;
            // A ReentrantLock, not synchronized: blocking I/O inside synchronized pins the virtual thread's
            // carrier (Java 21), and enough pinned carriers starve the HTTP client and deadlock the gateway.
            session.upstreamLock.lock();
            try {
                us = session.upstream.get(name);
                if (us == null) {
                    us = up.initialize(session.protocolVersion());
                    session.upstream.put(name, us);
                }
            } finally {
                session.upstreamLock.unlock();
            }
            try {
                return up.call(us, method, params, notify);
            } catch (UpstreamClient.SessionExpiredException e) {
                session.upstream.remove(name);
            }
        }
        throw new UpstreamClient.UpstreamException(name + ": session could not be re-established");
    }

    public void closeSession(GatewaySessions.Session session) {
        session.upstream.forEach((name, us) -> {
            UpstreamClient up = d.upstreams().get(name);
            if (up != null) up.terminate(us);
        });
        session.upstream.clear();
        d.taintStore().clear(session.id());
        d.taintStore().clear(privateKey(session));
    }

    private JsonNode deny(Span span, DecisionRecord base, long t0, JsonNode id, Policy policy, String ruleId, String reason) {
        return finishDenied(span, base, t0, id, Decision.BLOCKED, ruleId, reason, null,
                Refusals.hint(policy, base.tool(), ruleId, null));
    }

    private JsonNode finishDenied(Span span, DecisionRecord base, long t0, JsonNode id, Decision decision,
                                  String ruleId, String reason, String by, String hint) {
        DecisionRecord r = base.withDecision(decision, ruleId, reason, by, ms(t0), null);
        audit(r);
        d.feed().put(r);
        d.telemetry().finish(span, r);
        String msg = "Blocked by Secure MCP Gateway (rule " + ruleId + ", policy " + r.policyVersion() + "): " + reason
                + (hint == null ? "" : "\nWhat you can do: " + hint);
        return Jsonrpc.toolError(json, id, msg, r.id());
    }

    /** Records a decision that is not a tools/call (auth failures, unknown agents, hidden tools). */
    public void recordSimple(GatewaySessions.Session session, Policy policy, String method, String tool, String server,
                             Decision decision, String ruleId, String reason) {
        recordAuthFailure(policy == null ? null : policy.agent(), session == null ? null : session.id(), method, tool,
                server, decision, ruleId, reason, policy == null ? null : policy.version());
    }

    public void recordAuthFailure(String agent, String sessionId, String method, String tool, String server,
                                  Decision decision, String ruleId, String reason, String policyVersion) {
        DecisionRecord r = new DecisionRecord("dec_" + UUID.randomUUID().toString().substring(0, 12), Instant.now().toString(),
                agent, sessionId, method, tool, server, decision, ruleId, reason, policyVersion, null, null, null,
                null, null, null, null);
        audit(r);
        d.feed().put(r);
    }

    private void audit(DecisionRecord r) {
        try {
            d.audit().append(r);
        } catch (IOException e) {
            log.error("AUDIT WRITE FAILED for {}", r.id(), e);
        }
    }

    private String toJson(Object o) {
        try {
            return json.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return String.valueOf(o);
        }
    }

    private static double ms(long startNanos) {
        return Math.round((System.nanoTime() - startNanos) / 10_000.0) / 100.0;
    }

    /** Servers whose output is untrusted per the gateway config. */
    public Set<String> untrustedServers() {
        Set<String> out = new LinkedHashSet<>();
        d.upstreams().forEach((k, v) -> { if (v.server().untrusted()) out.add(k); });
        return out;
    }

    public Set<String> serverNames() {
        return Set.copyOf(d.upstreams().keySet());
    }

    public Map<String, Object> describeServers() {
        Map<String, Object> m = new LinkedHashMap<>();
        d.upstreams().forEach((k, v) -> m.put(k, Map.of("url", v.server().url(), "trust", v.server().untrusted() ? "untrusted" : "trusted")));
        return m;
    }
}
