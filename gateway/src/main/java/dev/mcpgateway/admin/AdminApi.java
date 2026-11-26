package dev.mcpgateway.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import dev.mcpgateway.approval.ApprovalService;
import dev.mcpgateway.audit.AuditLog;
import dev.mcpgateway.audit.DecisionFeed;
import dev.mcpgateway.audit.DecisionRecord;
import dev.mcpgateway.pinning.DescriptionPinStore;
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
 * Admin API for the dashboard (FR-14). Bound to a separate port; read-only except for approval verdicts and
 * re-approving pinned descriptions. Policies change only through Git (DD-14).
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

    public AdminApi(ObjectMapper json, DecisionFeed feed, ApprovalService approvals, PolicyStore policies,
                    GatewaySessions sessions, TaintStore taint, DescriptionPinStore pins, AuditLog audit,
                    Gateway gateway, String token) {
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
