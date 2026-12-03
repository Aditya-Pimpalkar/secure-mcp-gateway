package dev.mcpgateway.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import dev.mcpgateway.audit.DecisionRecord.Decision;
import dev.mcpgateway.auth.JwtAuthenticator;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyStore;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.ProtocolVersions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * MCP Streamable HTTP endpoint (FR-01). Agents point at this URL instead of the server URL. All configured MCP
 * servers are exposed as one server, with tools named {@code <server>.<tool>}.
 */
public final class McpHttpHandler implements HttpHandler {
    private static final Logger log = LoggerFactory.getLogger(McpHttpHandler.class);
    static final int MAX_BODY = 4 * 1024 * 1024;
    static final List<String> SUPPORTED_VERSIONS = List.of(
            ProtocolVersions.MCP_2025_11_25, ProtocolVersions.MCP_2025_06_18, ProtocolVersions.MCP_2025_03_26);

    private final Gateway gateway;
    private final JwtAuthenticator auth;
    private final PolicyStore policies;
    private final GatewaySessions sessions;
    private final ObjectMapper json;
    private final String resourceMetadataUrl;

    public McpHttpHandler(Gateway gateway, JwtAuthenticator auth, PolicyStore policies, GatewaySessions sessions,
                          ObjectMapper json, String resourceMetadataUrl) {
        this.gateway = gateway;
        this.auth = auth;
        this.policies = policies;
        this.sessions = sessions;
        this.json = json;
        this.resourceMetadataUrl = resourceMetadataUrl;
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        try (ex) {
            // 1. authenticate every request
            JwtAuthenticator.AgentIdentity id;
            try {
                id = auth.authenticate(ex.getRequestHeaders().getFirst("Authorization"));
            } catch (JwtAuthenticator.AuthException e) {
                gateway.recordAuthFailure(null, null, ex.getRequestMethod(), null, null, Decision.BLOCKED, e.code(), e.getMessage(), null);
                ex.getResponseHeaders().add("WWW-Authenticate",
                        "Bearer error=\"invalid_token\", resource_metadata=\"" + resourceMetadataUrl + "\"");
                sendJson(ex, 401, errorBody(e.getMessage()));
                return;
            }
            // 2. unknown agents (no policy) are rejected; so is everything if policies failed to load
            Optional<Policy> maybePolicy = policies.forAgent(id.agentId());
            if (maybePolicy.isEmpty()) {
                String rule = policies.snapshot().policies().isEmpty() ? "policy.unavailable" : "auth.unknown_agent";
                gateway.recordAuthFailure(id.agentId(), null, ex.getRequestMethod(), null, null, Decision.BLOCKED, rule,
                        "no policy for agent " + id.agentId(), null);
                sendJson(ex, 403, errorBody("agent " + id.agentId() + " has no policy"));
                return;
            }
            Policy policy = maybePolicy.get();
            switch (ex.getRequestMethod()) {
                case "POST" -> post(ex, id, policy);
                case "DELETE" -> delete(ex, id);
                case "GET" -> {
                    ex.getResponseHeaders().add("Allow", "POST, DELETE");
                    ex.sendResponseHeaders(405, -1);
                }
                default -> ex.sendResponseHeaders(405, -1);
            }
        } catch (Exception e) {
            log.error("request failed", e);
            try {
                sendJson(ex, 500, errorBody("internal error"));
            } catch (IOException ignored) {
                // response already started
            }
        }
    }

    private void post(HttpExchange ex, JwtAuthenticator.AgentIdentity id, Policy policy) throws IOException {
        byte[] body;
        try (InputStream in = ex.getRequestBody()) {
            body = in.readNBytes(MAX_BODY + 1);
        }
        if (body.length > MAX_BODY) {
            sendJson(ex, 413, errorBody("request too large"));
            return;
        }
        JsonNode msg;
        try {
            msg = json.readTree(body);
        } catch (IOException e) {
            sendJson(ex, 400, Jsonrpc.error(json, null, McpSchema.ErrorCodes.PARSE_ERROR, "parse error"));
            return;
        }
        if (msg == null || !msg.isObject()) {
            sendJson(ex, 400, Jsonrpc.error(json, null, McpSchema.ErrorCodes.INVALID_REQUEST, "expected one JSON-RPC message"));
            return;
        }
        String method = msg.path("method").asText(null);
        boolean isRequest = method != null && msg.has("id");

        if (McpSchema.METHOD_INITIALIZE.equals(method)) {
            initialize(ex, id, msg);
            return;
        }
        Optional<GatewaySessions.Session> session = sessions.get(ex.getRequestHeaders().getFirst("Mcp-Session-Id"), id.agentId());
        if (session.isEmpty()) {
            boolean hadHeader = ex.getRequestHeaders().getFirst("Mcp-Session-Id") != null;
            sendJson(ex, hadHeader ? 404 : 400, Jsonrpc.error(json, msg.get("id"), McpSchema.ErrorCodes.INVALID_REQUEST,
                    hadHeader ? "session not found" : "missing Mcp-Session-Id"));
            return;
        }
        if (!isRequest) {
            // notifications and client responses: accepted, not forwarded
            ex.sendResponseHeaders(202, -1);
            return;
        }
        GatewaySessions.Session s = session.get();
        switch (method) {
            case McpSchema.METHOD_PING -> sendJson(ex, 200, Jsonrpc.result(json, msg.get("id"), json.createObjectNode()));
            case McpSchema.METHOD_TOOLS_LIST -> sendJson(ex, 200, gateway.toolsList(s, policy, msg));
            case McpSchema.METHOD_TOOLS_CALL -> toolsCall(ex, s, policy, msg);
            case "resources/list" -> sendJson(ex, 200, gateway.resourcesList(s, policy, msg, false));
            case "resources/templates/list" -> sendJson(ex, 200, gateway.resourcesList(s, policy, msg, true));
            case "resources/read" -> sendJson(ex, 200, gateway.resourcesRead(s, policy, msg));
            case "prompts/list" -> sendJson(ex, 200, gateway.promptsList(s, policy, msg));
            case "prompts/get" -> sendJson(ex, 200, gateway.promptsGet(s, policy, msg));
            default -> {
                gateway.recordSimple(s, policy, method, null, null, Decision.BLOCKED, "policy.method.not_supported",
                        "method " + method + " is not proxied (deny by default)");
                sendJson(ex, 200, Jsonrpc.error(json, msg.get("id"), McpSchema.ErrorCodes.METHOD_NOT_FOUND,
                        "method not available through the gateway: " + method));
            }
        }
    }

    private void initialize(HttpExchange ex, JwtAuthenticator.AgentIdentity id, JsonNode msg) throws IOException {
        String requested = msg.path("params").path("protocolVersion").asText(ProtocolVersions.MCP_2025_06_18);
        String version = SUPPORTED_VERSIONS.contains(requested) ? requested : SUPPORTED_VERSIONS.getFirst();
        GatewaySessions.Session s = sessions.create(id.agentId(), version);
        ObjectNode result = json.createObjectNode();
        result.put("protocolVersion", version);
        ObjectNode caps = result.putObject("capabilities");
        caps.putObject("tools").put("listChanged", false);
        caps.putObject("resources").put("listChanged", false).put("subscribe", false);
        caps.putObject("prompts").put("listChanged", false);
        ObjectNode info = result.putObject("serverInfo");
        info.put("name", "secure-mcp-gateway");
        info.put("version", "0.1.0");
        result.put("instructions", "Tools and prompts are named <server>.<name>. Calls are checked against the policy for agent "
                + id.agentId() + "; blocked calls return isError with the rule that matched.");
        ex.getResponseHeaders().add("Mcp-Session-Id", s.id());
        sendJson(ex, 200, Jsonrpc.result(json, msg.get("id"), result));
    }

    private void toolsCall(HttpExchange ex, GatewaySessions.Session s, Policy policy, JsonNode msg) throws IOException {
        String accept = String.valueOf(ex.getRequestHeaders().getFirst("Accept"));
        boolean sseOk = accept.contains("text/event-stream");
        if (!sseOk) {
            sendJson(ex, 200, gateway.toolsCall(s, policy, msg, n -> {}));
            return;
        }
        // Stream: start SSE lazily on the first upstream notification, else reply with plain JSON.
        AtomicBoolean streaming = new AtomicBoolean(false);
        OutputStream[] out = new OutputStream[1];
        Consumer<JsonNode> relay = n -> {
            try {
                if (streaming.compareAndSet(false, true)) {
                    ex.getResponseHeaders().add("Content-Type", "text/event-stream");
                    ex.getResponseHeaders().add("Cache-Control", "no-cache");
                    ex.sendResponseHeaders(200, 0);
                    out[0] = ex.getResponseBody();
                }
                writeEvent(out[0], n);
            } catch (IOException e) {
                log.debug("client stream closed: {}", e.getMessage());
            }
        };
        JsonNode response = gateway.toolsCall(s, policy, msg, relay);
        if (streaming.get()) {
            writeEvent(out[0], response);
            out[0].close();
        } else {
            sendJson(ex, 200, response);
        }
    }

    private void writeEvent(OutputStream out, JsonNode n) throws IOException {
        out.write(("event: message\ndata: " + json.writeValueAsString(n) + "\n\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private void delete(HttpExchange ex, JwtAuthenticator.AgentIdentity id) throws IOException {
        Optional<GatewaySessions.Session> s = sessions.remove(ex.getRequestHeaders().getFirst("Mcp-Session-Id"), id.agentId());
        if (s.isEmpty()) {
            ex.sendResponseHeaders(404, -1);
            return;
        }
        gateway.closeSession(s.get());
        ex.sendResponseHeaders(204, -1);
    }

    private ObjectNode errorBody(String message) {
        ObjectNode n = json.createObjectNode();
        n.put("error", message);
        return n;
    }

    private void sendJson(HttpExchange ex, int status, JsonNode body) throws IOException {
        byte[] bytes = json.writeValueAsBytes(body);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }
}
