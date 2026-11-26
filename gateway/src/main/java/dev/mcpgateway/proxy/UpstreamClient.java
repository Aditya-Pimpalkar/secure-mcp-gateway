package dev.mcpgateway.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.mcpgateway.config.GatewayConfig;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.ProtocolVersions;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Minimal MCP client for one upstream server over Streamable HTTP. Handles both JSON and SSE responses and
 * relays any notifications that arrive before the final response.
 */
public final class UpstreamClient {

    public static class UpstreamException extends IOException {
        public UpstreamException(String msg) { super(msg); }
        public UpstreamException(String msg, Throwable cause) { super(msg, cause); }
    }

    /** An upstream MCP session. */
    public record Session(String sessionId, String protocolVersion) {}

    private static final String GATEWAY_VERSION = "0.1.0";

    private final GatewayConfig.Server server;
    private final HttpClient http;
    private final ObjectMapper json;
    private final AtomicLong ids = new AtomicLong();

    public UpstreamClient(GatewayConfig.Server server, HttpClient http, ObjectMapper json) {
        this.server = server;
        this.http = http;
        this.json = json;
    }

    public GatewayConfig.Server server() { return server; }

    public Session initialize(String protocolVersion) throws IOException {
        ObjectNode params = json.createObjectNode();
        params.put("protocolVersion", protocolVersion == null ? ProtocolVersions.MCP_2025_06_18 : protocolVersion);
        params.set("capabilities", json.createObjectNode());
        ObjectNode info = params.putObject("clientInfo");
        info.put("name", "secure-mcp-gateway");
        info.put("version", GATEWAY_VERSION);
        Exchange ex = post(null, null, request(McpSchema.METHOD_INITIALIZE, params), n -> {});
        JsonNode resp = ex.response().orElseThrow(() -> new UpstreamException(server.name() + ": no initialize response"));
        if (resp.has("error")) throw new UpstreamException(server.name() + ": initialize failed: " + resp.get("error"));
        String negotiated = resp.path("result").path("protocolVersion").asText(protocolVersion);
        Session s = new Session(ex.sessionId(), negotiated);
        ObjectNode note = json.createObjectNode();
        note.put("jsonrpc", "2.0");
        note.put("method", McpSchema.METHOD_NOTIFICATION_INITIALIZED);
        post(s.sessionId(), s.protocolVersion(), note, n -> {});
        return s;
    }

    /** Sends a request and returns the matching JSON-RPC response. Notifications seen first go to {@code onNotification}. */
    public JsonNode call(Session session, String method, JsonNode params, Consumer<JsonNode> onNotification) throws IOException {
        ObjectNode req = request(method, params);
        Exchange ex = post(session.sessionId(), session.protocolVersion(), req, onNotification);
        return ex.response().orElseThrow(() -> new UpstreamException(server.name() + ": no response to " + method));
    }

    public void terminate(Session session) {
        if (session == null || session.sessionId() == null) return;
        try {
            HttpRequest r = HttpRequest.newBuilder(URI.create(server.url())).timeout(Duration.ofSeconds(5))
                    .header("Mcp-Session-Id", session.sessionId())
                    .header("MCP-Protocol-Version", session.protocolVersion())
                    .DELETE().build();
            http.send(r, HttpResponse.BodyHandlers.discarding());
        } catch (Exception ignored) {
            // best effort
        }
    }

    private ObjectNode request(String method, JsonNode params) {
        ObjectNode req = json.createObjectNode();
        req.put("jsonrpc", "2.0");
        req.put("id", "gw-" + ids.incrementAndGet());
        req.put("method", method);
        if (params != null && !params.isNull()) req.set("params", params);
        return req;
    }

    private record Exchange(String sessionId, Optional<JsonNode> response) {}

    private Exchange post(String sessionId, String protocolVersion, ObjectNode message, Consumer<JsonNode> onNotification) throws IOException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(server.url()))
                .timeout(Duration.ofSeconds(server.timeout()))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(message)));
        if (sessionId != null) b.header("Mcp-Session-Id", sessionId);
        if (protocolVersion != null) b.header("MCP-Protocol-Version", protocolVersion);
        if (server.headers() != null) server.headers().forEach(b::header);

        HttpResponse<InputStream> resp;
        try {
            resp = http.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpstreamException(server.name() + ": interrupted");
        } catch (IOException e) {
            throw new UpstreamException(server.name() + ": unreachable: " + e.getMessage(), e);
        }
        String sid = resp.headers().firstValue("Mcp-Session-Id").orElse(sessionId);
        int status = resp.statusCode();
        try (InputStream body = resp.body()) {
            if (status == 404 && sessionId != null) throw new SessionExpiredException(server.name());
            if (status == 202 || status == 204) return new Exchange(sid, Optional.empty());
            if (status >= 400) {
                String text = new String(body.readNBytes(2000), StandardCharsets.UTF_8);
                throw new UpstreamException(server.name() + ": HTTP " + status + " " + text);
            }
            String ct = resp.headers().firstValue("Content-Type").orElse("").toLowerCase();
            Object id = message.has("id") ? message.get("id").asText() : null;
            if (ct.startsWith("text/event-stream")) {
                return new Exchange(sid, readSse(body, id, onNotification));
            }
            byte[] bytes = body.readAllBytes();
            if (bytes.length == 0) return new Exchange(sid, Optional.empty());
            return new Exchange(sid, Optional.of(json.readTree(bytes)));
        }
    }

    private Optional<JsonNode> readSse(InputStream body, Object id, Consumer<JsonNode> onNotification) throws IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(body, StandardCharsets.UTF_8));
        StringBuilder data = new StringBuilder();
        String line;
        while ((line = r.readLine()) != null) {
            if (line.isEmpty()) {
                if (!data.isEmpty()) {
                    JsonNode msg = json.readTree(data.toString());
                    data.setLength(0);
                    boolean isResponse = !msg.has("method") && msg.has("id");
                    if (isResponse && (id == null || id.equals(msg.get("id").asText()))) return Optional.of(msg);
                    if (msg.has("method")) onNotification.accept(msg);
                }
                continue;
            }
            if (line.startsWith("data:")) {
                if (!data.isEmpty()) data.append('\n');
                data.append(line.substring(5).stripLeading());
            }
            // "event:", "id:", "retry:" and comments are ignored
        }
        return Optional.empty();
    }

    public static final class SessionExpiredException extends UpstreamException {
        public SessionExpiredException(String server) { super(server + ": upstream session expired"); }
    }
}
