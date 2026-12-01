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
import dev.mcpgateway.pinning.DescriptionPinStore;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.ratelimit.RateLimiter;
import dev.mcpgateway.taint.ConfidentialityChecker;
import dev.mcpgateway.taint.Indicator;
import dev.mcpgateway.taint.IndicatorExtractor;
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
            Map<String, UpstreamClient> upstreams) {}

    private final Deps d;
    private final ObjectMapper json;
    private final ConfidentialityChecker confidentiality = new ConfidentialityChecker();

    public Gateway(Deps deps) {
        this.d = deps;
        this.json = deps.json();
    }

    public Deps deps() { return d; }

    // ---------------------------------------------------------------------------------------------------- tools/list

    public JsonNode toolsList(GatewaySessions.Session session, Policy policy, JsonNode request) {
        ArrayNode tools = json.createArrayNode();
        Set<String> servers = new LinkedHashSet<>();
        for (Policy.ToolRule r : policy.tools()) if (r.allowed()) servers.add(r.server());
        for (String server : servers) {
            UpstreamClient up = d.upstreams().get(server);
            if (up == null) continue;
            try {
                for (JsonNode tool : listAll(session, up)) {
                    String qualified = server + "." + tool.path("name").asText();
                    if (!d.engine().isVisible(policy, qualified)) continue;
                    if (d.pins().check(qualified, tool) == DescriptionPinStore.Status.CHANGED) {
                        recordSimple(session, policy, "tools/list", qualified, server, Decision.BLOCKED,
                                "pin.description_changed", "tool description changed since it was pinned; hidden until re-approved");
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
                return deny(span, base, t0, id, "ratelimit.exceeded", "more than " + limit + " calls per minute");
            }
            // 2. known server and pinned description
            UpstreamClient up = server == null ? null : d.upstreams().get(server);
            if (up == null) {
                return deny(span, base, t0, id, "policy.server.unknown", "no MCP server for tool " + tool);
            }
            if (d.pins().isBlocked(tool)) {
                return deny(span, base, t0, id, "pin.description_changed", "tool description changed since it was pinned");
            }
            // 3. policy
            PolicyEngine.Result pr = d.engine().evaluate(policy, tool, args);
            if (!pr.allowed()) {
                // Policy decides; taint evidence is still attached so reviewers can see where the value came from.
                DecisionRecord withEvidence = base;
                TaintStore.SessionTaint st = d.taintStore().get(session.id());
                Policy.ToolRule evidenceRule = pr.rule() != null ? pr.rule()
                        : new Policy.ToolRule(tool, true, false, null, true, null, null, null, null);
                TaintChecker.Result tr = d.taintChecker().check(policy, evidenceRule, st, args);
                if (!tr.matches().isEmpty()) withEvidence = withTaint(base, tr, st);
                return deny(span, withEvidence, t0, id, pr.ruleId(), pr.reason());
            }
            Policy.ToolRule rule = pr.rule();
            DecisionRecord rec = base.withDecision(Decision.ALLOWED, pr.ruleId(), pr.reason(), null, null, null);

            // 4. private data: content from a confidential source may not leave through a sink
            TaintStore.SessionTaint priv = d.taintStore().get(privateKey(session));
            ConfidentialityChecker.Result cr = confidentiality.check(rule, priv, args);
            if (cr.leak()) {
                rec = withTaint(rec, new TaintChecker.Result(true, "flow.confidential.leak", cr.matches(), false), priv);
                Gate g = gate(rule.effectiveOnLeak(), span, rec, t0, id, session, policy, "flow.confidential.leak",
                        "argument would send content from a private source out through " + tool, args);
                if (g.denied() != null) return g.denied();
                rec = g.rec();
                t0 = g.t0();
            }

            // 5. untrusted content: did an untrusted page steer this call?
            TaintStore.SessionTaint st = d.taintStore().get(session.id());
            TaintChecker.Result tr = d.taintChecker().check(policy, rule, st, args);
            if (tr.tainted()) {
                rec = withTaint(rec, tr, st);
                String why = tr.sessionRule()
                        ? "session read untrusted content and " + tool + " is sensitive"
                        : "argument reuses content from an untrusted source";
                // a person who just approved this call is not asked a second time
                Policy.OnTaint action = rec.decision() == Decision.APPROVED && rule.effectiveOnTaint() == Policy.OnTaint.REQUIRE_APPROVAL
                        ? Policy.OnTaint.FLAG : rule.effectiveOnTaint();
                if (rec.decision() != Decision.APPROVED || action == Policy.OnTaint.BLOCK) {
                    Gate g = gate(action, span, rec, t0, id, session, policy, tr.ruleId(), why, args);
                    if (g.denied() != null) return g.denied();
                    rec = g.rec();
                    t0 = g.t0();
                }
            } else if (rule.alwaysRequiresApproval() && rec.decision() != Decision.APPROVED) {
                long spent = System.nanoTime() - t0;
                ApprovalService.Verdict v = awaitApproval(session, policy, rec, "policy.tool.require_approval",
                        tool + " always requires approval", args);
                t0 = System.nanoTime() - spent;
                if (v.outcome() != ApprovalService.Outcome.APPROVED) {
                    return finishDenied(span, rec, t0, id, Decision.REJECTED, "policy.tool.require_approval",
                            "approval " + v.outcome().name().toLowerCase(), v.by());
                }
                rec = rec.withDecision(Decision.APPROVED, "policy.tool.require_approval", "approved", v.by(), null, null);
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
                recordTaint(session, server, upstreamTool, rec.id(), resp, args);
            }
            if (policy.taint().isConfidential(server, tool) && !resp.path("result").path("isError").asBoolean(false)) {
                recordPrivate(session, server, upstreamTool, rec.id(), resp, args);
            }
            double totalOverhead = preMs + ms(p0);
            DecisionRecord done = rec.withDecision(rec.decision(), rec.ruleId(), rec.reason(), rec.approvedBy(), totalOverhead, upMs);
            d.feed().put(done);
            d.telemetry().finish(span, done);
            return Jsonrpc.passthrough(json, id, resp);
        } catch (TaintStore.TaintStoreUnavailableException e) {
            return deny(span, base, t0, id, "taint.store_unavailable", "taint store unavailable; failing closed");
        } catch (UpstreamClient.UpstreamException e) {
            log.warn("upstream error for {}: {}", tool, e.getMessage());
            DecisionRecord err = base.withDecision(Decision.BLOCKED, "upstream.error", e.getMessage(), null, ms(t0), null);
            d.feed().put(err);
            d.telemetry().finish(span, err);
            return Jsonrpc.toolError(json, id, "Upstream MCP server error: " + e.getMessage(), err.id());
        } catch (Exception e) {
            log.error("tools/call failed closed for {}", tool, e);
            return deny(span, base, t0, id, "gateway.internal_error", "internal error; failing closed");
        }
    }

    /** Outcome of applying a block / require_approval / flag action: either a denial to return, or the updated record. */
    private record Gate(JsonNode denied, DecisionRecord rec, long t0) {}

    private Gate gate(Policy.OnTaint action, Span span, DecisionRecord rec, long t0, JsonNode id,
                      GatewaySessions.Session session, Policy policy, String ruleId, String why, Map<String, Object> args) {
        return switch (action) {
            case BLOCK -> new Gate(deny(span, rec, t0, id, ruleId, why), rec, t0);
            case REQUIRE_APPROVAL -> {
                long spent = System.nanoTime() - t0;
                ApprovalService.Verdict v = awaitApproval(session, policy, rec, ruleId, why, args);
                long resumed = System.nanoTime() - spent; // exclude the human wait from gateway overhead
                if (v.outcome() != ApprovalService.Outcome.APPROVED) {
                    yield new Gate(finishDenied(span, rec, resumed, id, Decision.REJECTED, ruleId,
                            why + "; approval " + v.outcome().name().toLowerCase() + " (" + v.reason() + ")", v.by()), rec, resumed);
                }
                yield new Gate(null, rec.withDecision(Decision.APPROVED, ruleId, why + "; approved", v.by(), null, null), resumed);
            }
            case FLAG -> new Gate(null, rec.withDecision(Decision.TAINTED, ruleId, why + "; allowed and flagged", null, null, null), t0);
        };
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

    private void recordTaint(GatewaySessions.Session session, String server, String tool, String callId,
                             JsonNode resp, Map<String, Object> args) throws TaintStore.TaintStoreUnavailableException {
        String text = resultText(resp);
        // Decode base64 / hex chunks too, so an encoded instruction still leaves its indicators behind.
        Map<String, Indicator> found = new java.util.LinkedHashMap<>();
        for (String variant : IndicatorExtractor.decodedVariants(text)) IndicatorExtractor.extract(variant).forEach(found::putIfAbsent);
        // Indicators the agent itself supplied (for example the URL it fetched) are not evidence of injection.
        Set<String> own = new HashSet<>(IndicatorExtractor.extract(toJson(args)).keySet());
        List<Indicator> indicators = found.entrySet().stream().filter(e -> !own.contains(e.getKey())).map(Map.Entry::getValue).toList();
        String excerpt = Redactor.redact(text.length() > 4000 ? text.substring(0, 4000) + "…" : text);
        d.taintStore().record(session.id(), new TaintStore.Source(server, tool, callId, excerpt, Instant.now()), indicators);
    }

    /** Remembers a private source's output so it can be recognised if a later call tries to send it out. */
    private void recordPrivate(GatewaySessions.Session session, String server, String tool, String callId,
                               JsonNode resp, Map<String, Object> args) throws TaintStore.TaintStoreUnavailableException {
        String text = resultText(resp);
        Set<String> own = new HashSet<>(IndicatorExtractor.extract(toJson(args)).keySet());
        List<Indicator> indicators = ConfidentialityChecker.privateIndicators(text, own);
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

    private JsonNode deny(Span span, DecisionRecord base, long t0, JsonNode id, String ruleId, String reason) {
        return finishDenied(span, base, t0, id, Decision.BLOCKED, ruleId, reason, null);
    }

    private JsonNode finishDenied(Span span, DecisionRecord base, long t0, JsonNode id, Decision decision,
                                  String ruleId, String reason, String by) {
        DecisionRecord r = base.withDecision(decision, ruleId, reason, by, ms(t0), null);
        audit(r);
        d.feed().put(r);
        d.telemetry().finish(span, r);
        String msg = "Blocked by Secure MCP Gateway (rule " + ruleId + ", policy " + r.policyVersion() + "): " + reason;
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

    public Map<String, Object> describeServers() {
        Map<String, Object> m = new LinkedHashMap<>();
        d.upstreams().forEach((k, v) -> m.put(k, Map.of("url", v.server().url(), "trust", v.server().untrusted() ? "untrusted" : "trusted")));
        return m;
    }
}
