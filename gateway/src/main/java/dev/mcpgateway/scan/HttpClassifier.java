package dev.mcpgateway.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/**
 * Calls an external injection classifier (for example a small model such as Prompt Guard behind an HTTP wrapper).
 * Request: {@code POST url {"text": "..."}}. Response: {@code {"score": 0..1}}, optionally {@code "evidence"}.
 */
public final class HttpClassifier implements InjectionClassifier {

    static final int MAX_CHARS = 100_000;

    private final URI url;
    private final Duration timeout;
    private final HttpClient http;
    private final ObjectMapper json = new ObjectMapper();

    public HttpClassifier(String url, Duration timeout) {
        this.url = URI.create(url);
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public Verdict classify(String text) throws IOException {
        String t = text == null ? "" : text.length() > MAX_CHARS ? text.substring(0, MAX_CHARS) : text;
        HttpRequest req = HttpRequest.newBuilder(url).timeout(timeout).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("text", t)))).build();
        try {
            HttpResponse<String> r = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() / 100 != 2) throw new IOException("classifier returned HTTP " + r.statusCode());
            JsonNode body = json.readTree(r.body());
            if (!body.path("score").isNumber()) throw new IOException("classifier response has no numeric score");
            double score = Math.max(0, Math.min(1, body.get("score").asDouble()));
            return new Verdict(score, body.path("evidence").isTextual() ? body.get("evidence").asText() : null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("classifier call interrupted", e);
        }
    }

    @Override
    public String name() { return "http"; }
}
