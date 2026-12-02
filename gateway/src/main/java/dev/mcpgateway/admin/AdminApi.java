package dev.mcpgateway.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import dev.mcpgateway.approval.ApprovalService;
import dev.mcpgateway.audit.AuditLog;
import dev.mcpgateway.audit.DecisionFeed;
import dev.mcpgateway.audit.DecisionRecord;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLGenerator;
import dev.mcpgateway.decision.Scenarios;
import dev.mcpgateway.decision.Simulator;
import dev.mcpgateway.pinning.DescriptionPinStore;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.policy.PolicyLoader;
import dev.mcpgateway.policy.PolicyValidationException;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyStore;
import dev.mcpgateway.proxy.Gateway;
import dev.mcpgateway.proxy.GatewaySessions;
import dev.mcpgateway.taint.TaintStore;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Admin API for the dashboard (FR-14). Bound to a separate port. Writes: approval verdicts, re-approving pinned
 * descriptions, and (only with GATEWAY_POLICY_EDITS=1, meant for local use) saving a policy from the playground.
 * In a shared deployment policies change through Git (DD-14); the playground there only simulates.
 */
public final class AdminApi implements HttpHandler {

    private final ObjectMapper json;
    private final DecisionFeed feed;
    private final ApprovalService approvals;
    private final PolicyStore policies;
    private final GatewaySessions sessions;
    private final TaintStore taint;
    private final DescriptionPinStore pins;
    private final AuditLog audit;
    private final Gateway gateway;
    private final byte[] token;
    private final boolean policyEdits;
    private static final ObjectMapper YAML_IN = new ObjectMapper(new YAMLFactory());
    private static final ObjectMapper YAML_OUT = new ObjectMapper(new YAMLFactory()
            .disable(YAMLGenerator.Feature.WRITE_DOC_START_MARKER)
            .enable(YAMLGenerator.Feature.MINIMIZE_QUOTES));

    public AdminApi(ObjectMapper json, DecisionFeed feed, ApprovalService approvals, PolicyStore policies,
                    GatewaySessions sessions, TaintStore taint, DescriptionPinStore pins, AuditLog audit,
                    Gateway gateway, String token, boolean policyEdits) {
        this.json = json;
        this.feed = feed;
        this.approvals = approvals;
        this.policies = policies;
        this.sessions = sessions;
        this.taint = taint;
        this.pins = pins;
        this.audit = audit;
        this.gateway = gateway;
        this.token = token.getBytes(StandardCharsets.UTF_8);
        this.policyEdits = policyEdits;
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        try (ex) {
            if (!authorized(ex)) {
                send(ex, 401, Map.of("error", "admin token required"));
                return;
            }
            String path = ex.getRequestURI().getPath().replaceFirst("^/admin", "");
            Map<String, String> q = query(ex.getRequestURI().getRawQuery());
            String m = ex.getRequestMethod();
            String[] seg = path.split("/");
            try {
                if (m.equals("GET") && path.equals("/stats")) {
                    Map<String, Object> s = new LinkedHashMap<>(feed.stats());
                    s.put("sessions", sessions.all().size());
                    s.put("audit_entries", audit.count());
                    s.put("audit_head", audit.head());
                    s.put("policy_loaded_at", policies.snapshot().loadedAt().toString());
                    s.put("policy_errors", policies.snapshot().lastErrors());
                    send(ex, 200, s);
                } else if (m.equals("GET") && path.equals("/decisions")) {
                    int limit = Math.min(500, Integer.parseInt(q.getOrDefault("limit", "100")));
                    send(ex, 200, feed.recent(limit, filter(q)));
                } else if (m.equals("GET") && path.equals("/sessions")) {
                    List<Map<String, Object>> out = new ArrayList<>();
                    for (GatewaySessions.Session s : sessions.all()) {
                        TaintStore.SessionTaint t = taint.get(s.id());
                        out.add(Map.of("id", s.id(), "agent", s.agentId(), "createdAt", s.createdAt().toString(),
                                "lastSeen", s.lastSeen().toString(), "tainted", t.tainted(), "indicators", t.entries().size()));
                    }
                    send(ex, 200, out);
                } else if (m.equals("GET") && seg.length == 3 && seg[1].equals("sessions")) {
                    String id = seg[2];
                    TaintStore.SessionTaint t = taint.get(id);
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("id", id);
                    out.put("open", sessions.all().stream().anyMatch(x -> x.id().equals(id)));
                    out.put("tainted", t.tainted());
                    out.put("sources", t.sources());
                    List<Map<String, Object>> indicators = new ArrayList<>();
                    for (TaintStore.Entry e : t.entries()) {
                        indicators.add(Map.of("id", e.indicator().id(), "type", e.indicator().type().name(),
                                "value", e.indicator().raw(), "sourceCallId", e.source().callId(), "server", e.source().server()));
                    }
                    out.put("indicators", indicators);
                    out.put("timeline", feed.forSession(id));
                    send(ex, 200, out);
                } else if (m.equals("GET") && path.equals("/approvals")) {
                    send(ex, 200, approvals.pending());
                } else if (m.equals("POST") && seg.length == 4 && seg[1].equals("approvals")
                        && (seg[3].equals("approve") || seg[3].equals("reject"))) {
                    JsonNode body = readBody(ex);
                    String by = body.path("by").asText("dashboard");
                    String reason = body.path("reason").asText("");
                    boolean ok = approvals.decide(seg[2], seg[3].equals("approve"), by, reason);
                    send(ex, ok ? 200 : 404, Map.of("ok", ok));
                } else if (m.equals("GET") && path.equals("/agents")) {
                    List<Map<String, Object>> out = new ArrayList<>();
                    for (Policy p : policies.snapshot().policies().values()) {
                        Map<String, Object> a = new LinkedHashMap<>();
                        a.put("agent", p.agent());
                        a.put("version", p.version());
                        a.put("source", p.source());
                        a.put("taint", p.taint());
                        a.put("egress", p.egress());
                        a.put("rateLimit", p.rateLimit());
                        a.put("tools", p.tools());
                        out.add(a);
                    }
                    send(ex, 200, out);
                } else if (m.equals("GET") && path.equals("/servers")) {
                    send(ex, 200, gateway.describeServers());
                } else if (m.equals("GET") && path.equals("/pins")) {
                    send(ex, 200, Map.of("pins", pins.pins(), "drifted", pins.drifted()));
                } else if (m.equals("POST") && seg.length == 4 && seg[1].equals("pins") && seg[3].equals("approve")) {
                    boolean ok = pins.approve(URLDecoder.decode(seg[2], StandardCharsets.UTF_8));
                    send(ex, ok ? 200 : 404, Map.of("ok", ok));
                } else if (path.startsWith("/playground/")) {
                    playground(ex, m, path, seg);
                } else if (m.equals("POST") && path.equals("/policies/reload")) {
                    boolean ok = policies.reload();
                    send(ex, ok ? 200 : 422, Map.of("ok", ok, "errors", policies.snapshot().lastErrors()));
                } else {
                    send(ex, 404, Map.of("error", "not found"));
                }
            } catch (NumberFormatException e) {
                send(ex, 400, Map.of("error", "bad number"));
            } catch (TaintStore.TaintStoreUnavailableException e) {
                send(ex, 503, Map.of("error", "taint store unavailable"));
            }
        }
    }

    // ------------------------------------------------------------------------------------------- playground

    /** Regex budget per pattern match for policies written in the playground (someone else's patterns). */
    static final long PLAYGROUND_REGEX_BUDGET_MS = 50;

    private void playground(HttpExchange ex, String m, String path, String[] seg) throws IOException {
        if (m.equals("GET") && path.equals("/playground/scenarios")) {
            send(ex, 200, Scenarios.builtin());
        } else if (m.equals("GET") && path.equals("/playground/catalog")) {
            send(ex, 200, catalog());
        } else if (m.equals("GET") && seg.length == 4 && seg[2].equals("policy")) {
            String agent = seg[3];
            var text = policies.sourceText(agent);
            if (text.isEmpty()) {
                send(ex, 404, Map.of("error", "no policy for " + agent));
                return;
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("agent", agent);
            out.put("source", policies.forAgent(agent).map(Policy::source).orElse(null));
            out.put("yaml", text.get());
            out.put("model", YAML_IN.readTree(text.get()));
            send(ex, 200, out);
        } else if (m.equals("POST") && path.equals("/playground/simulate")) {
            JsonNode body = readBody(ex);
            Draft draft = draft(body);
            if (draft.errors() != null) {
                send(ex, 200, Map.of("valid", false, "errors", draft.errors(), "yaml", draft.yaml() == null ? "" : draft.yaml()));
                return;
            }
            Simulator sim = new Simulator(new PolicyEngine(PLAYGROUND_REGEX_BUDGET_MS), gateway.untrustedServers(), gateway.serverNames());
            List<Simulator.Scenario> scenarios = Scenarios.builtin();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("valid", true);
            out.put("yaml", draft.yaml());
            out.put("shadow", draft.policy().shadow());
            try {
                List<Simulator.Result> results = sim.runAll(draft.policy(), scenarios);
                out.put("results", results);
                out.put("summary", Simulator.summary(results));
                String baselineAgent = body.path("baseline").asText(draft.policy().agent());
                policies.forAgent(baselineAgent).ifPresent(base -> {
                    Simulator baseSim = new Simulator(new PolicyEngine(), gateway.untrustedServers(), gateway.serverNames());
                    List<Simulator.Result> br = baseSim.runAll(base, scenarios);
                    out.put("baseline", Map.of("agent", base.agent(), "version", base.version(),
                            "results", br, "summary", Simulator.summary(br)));
                });
            } catch (PolicyEngine.RegexTimeoutException e) {
                send(ex, 200, Map.of("valid", false, "errors", List.of(e.getMessage()), "yaml", draft.yaml()));
                return;
            }
            send(ex, 200, out);
        } else if (m.equals("POST") && path.equals("/playground/apply")) {
            if (!policyEdits || !policies.editable()) {
                send(ex, 403, Map.of("error", "policy edits are turned off on this gateway (set GATEWAY_POLICY_EDITS=1 for local use)"));
                return;
            }
            Draft draft = draft(readBody(ex));
            if (draft.errors() != null) {
                send(ex, 422, Map.of("ok", false, "errors", draft.errors()));
                return;
            }
            List<String> errors = policies.write(draft.yaml());
            send(ex, errors.isEmpty() ? 200 : 422, Map.of("ok", errors.isEmpty(), "errors", errors,
                    "agent", draft.policy().agent(),
                    "source", policies.forAgent(draft.policy().agent()).map(Policy::source).orElse("")));
        } else {
            send(ex, 404, Map.of("error", "not found"));
        }
    }

    /** A policy submitted from the playground: as YAML text ("policy") or as a JSON object ("model"). */
    private record Draft(Policy policy, String yaml, List<String> errors) {}

    private Draft draft(JsonNode body) {
        String yaml;
        if (body.path("policy").isTextual()) {
            yaml = body.get("policy").asText();
        } else if (body.path("model").isObject()) {
            try {
                yaml = "# Edited in the policy playground.\n" + YAML_OUT.writeValueAsString(body.get("model"));
            } catch (IOException e) {
                return new Draft(null, null, List.of("cannot convert the policy to YAML"));
            }
        } else {
            return new Draft(null, null, List.of("send the policy as \"policy\" (YAML text) or \"model\" (an object)"));
        }
        try {
            return new Draft(PolicyLoader.parse(yaml, "playground"), yaml, null);
        } catch (PolicyValidationException e) {
            return new Draft(null, yaml, e.errors());
        }
    }

    /** Tools the playground offers: everything named in a loaded policy or a scenario, with the argument names seen. */
    private Map<String, Object> catalog() {
        Map<String, java.util.TreeSet<String>> tools = new java.util.TreeMap<>();
        for (Policy p : policies.snapshot().policies().values()) {
            for (Policy.ToolRule r : p.tools()) tools.computeIfAbsent(r.name(), k -> new java.util.TreeSet<>()).addAll(r.args().keySet());
        }
        for (Simulator.Scenario sc : Scenarios.builtin()) {
            for (Simulator.Step st : sc.steps()) tools.computeIfAbsent(st.call(), k -> new java.util.TreeSet<>()).addAll(st.args().keySet());
        }
        List<Map<String, Object>> list = new ArrayList<>();
        tools.forEach((k, v) -> list.add(Map.of("name", k, "args", List.copyOf(v))));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tools", list);
        out.put("servers", gateway.describeServers());
        out.put("agents", policies.snapshot().policies().keySet().stream().sorted().toList());
        out.put("editsEnabled", policyEdits && policies.editable());
        return out;
    }

    private Predicate<DecisionRecord> filter(Map<String, String> q) {
        String agent = q.get("agent"), tool = q.get("tool"), decision = q.get("decision");
        return r -> (agent == null || agent.equals(r.agent()))
                && (tool == null || (r.tool() != null && r.tool().contains(tool)))
                && (decision == null || r.decision().name().equalsIgnoreCase(decision));
    }

    private boolean authorized(HttpExchange ex) {
        String h = ex.getRequestHeaders().getFirst("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return false;
        return MessageDigest.isEqual(token, h.substring(7).trim().getBytes(StandardCharsets.UTF_8));
    }

    private JsonNode readBody(HttpExchange ex) throws IOException {
        byte[] b = ex.getRequestBody().readNBytes(64 * 1024);
        return b.length == 0 ? json.createObjectNode() : json.readTree(b);
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null) return m;
        for (String kv : raw.split("&")) {
            int i = kv.indexOf('=');
            if (i > 0) m.put(URLDecoder.decode(kv.substring(0, i), StandardCharsets.UTF_8),
                    URLDecoder.decode(kv.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }

    private void send(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = json.writeValueAsBytes(body);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

}
