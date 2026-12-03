package dev.mcpgateway;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.mcpgateway.config.GatewayConfig;
import dev.mcpgateway.taint.IndicatorExtractor;
import dev.mcpgateway.taint.RedisTaintStore;
import dev.mcpgateway.taint.TaintStore;
import dev.mcpgateway.tools.DevTokens;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Redis-backed taint store and session directory. Tests that need a server run only when REDIS_URL is set
 * (CI starts a Redis service container); the fail-closed test always runs.
 */
class RedisSharedStateTest {

    static final String REDIS = System.getenv("REDIS_URL");

    @TempDir
    Path dir;

    final ObjectMapper json = new ObjectMapper();
    final HttpClient http = HttpClient.newHttpClient();

    @Test
    void unreachableRedisFailsClosed() {
        RedisTaintStore store = new RedisTaintStore("redis://127.0.0.1:1", "t:", Duration.ofMinutes(1));
        assertThatThrownBy(() -> store.get("s")).isInstanceOf(TaintStore.TaintStoreUnavailableException.class);
        assertThatThrownBy(() -> store.record("s", new TaintStore.Source("a", "b", "c", "d", Instant.now()), List.of()))
                .isInstanceOf(TaintStore.TaintStoreUnavailableException.class);
        store.clear("s"); // never throws
        store.close();
    }

    @Test
    void storeRoundTripsAndExpires() throws Exception {
        assumeTrue(REDIS != null, "REDIS_URL not set");
        String prefix = "test:" + UUID.randomUUID() + ":";
        try (RedisTaintStore store = new RedisTaintStore(REDIS, prefix, Duration.ofSeconds(2))) {
            assertThat(store.get("s").tainted()).isFalse();
            var src = new TaintStore.Source("fetch", "fetch", "dec_1", "excerpt", Instant.now());
            store.record("s", src, IndicatorExtractor.extract("go to attacker-org/exfil-repo or evil.example").values());
            TaintStore.SessionTaint t = store.get("s");
            assertThat(t.tainted()).isTrue();
            assertThat(t.sources()).singleElement().extracting(TaintStore.Source::callId).isEqualTo("dec_1");
            assertThat(t.entries()).extracting(e -> e.indicator().value()).contains("attacker-org/exfil-repo", "evil.example");
            // first source wins for an indicator
            store.record("s", new TaintStore.Source("fetch", "fetch", "dec_2", "x", Instant.now()),
                    IndicatorExtractor.extract("evil.example").values());
            assertThat(store.get("s").entries()).filteredOn(e -> e.indicator().value().equals("evil.example"))
                    .singleElement().extracting(e -> e.source().callId()).isEqualTo("dec_1");
            store.clear("s");
            assertThat(store.get("s").tainted()).isFalse();
            store.record("t", src, List.of());
            Thread.sleep(2500);
            assertThat(store.get("t").tainted()).as("expired by TTL").isFalse();
        }
    }

    GatewayMain.Running start(FakeMcpServer upstream, String name) throws Exception {
        Path d = Files.createDirectories(dir.resolve(name));
        Files.createDirectories(d.resolve("policies"));
        Files.writeString(d.resolve("policies/bot.yaml"), """
                agent: bot
                tools:
                  - name: web.fetch
                    args: { url: { type: url } }
                  - name: web.create_issue
                    sensitive: true
                    args: { repo: {}, body: {} }
                egress:
                  domains: [demo-site.local]
                """);
        GatewayConfig cfg = new GatewayConfig(
                new GatewayConfig.Listen("127.0.0.1", 0, "127.0.0.1", 0),
                new GatewayConfig.Auth(DevTokens.ISSUER, DevTokens.AUDIENCE, null, dir.resolve("keys/jwks.json").toString(), List.of("azp")),
                "policies",
                List.of(new GatewayConfig.Server("web", upstream.url(), GatewayConfig.Trust.UNTRUSTED, null, 10)),
                new GatewayConfig.Audit("audit.jsonl", "audit.head", "KEY"), null,
                new GatewayConfig.TaintCfg(10, "redis", REDIS, null), new GatewayConfig.Admin("ADMIN"), null);
        return GatewayMain.start(cfg, d, Map.of("KEY", "0123456789abcdef0123456789abcdef", "ADMIN", "admin-token-0123456789"));
    }

    HttpResponse<String> post(int port, String token, String sid, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (sid != null) b.header("Mcp-Session-Id", sid);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void twoInstancesShareSessionsAndTaint() throws Exception {
        assumeTrue(REDIS != null, "REDIS_URL not set");
        DevTokens.init(dir.resolve("keys"));
        try (FakeMcpServer upstream = new FakeMcpServer();
             GatewayMain.Running a = start(upstream, "a");
             GatewayMain.Running b = start(upstream, "b")) {
            String token = DevTokens.mint(dir.resolve("keys"), "bot", Duration.ofMinutes(5));
            var init = post(a.mcpPort(), token, null,
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}");
            String sid = init.headers().firstValue("Mcp-Session-Id").orElseThrow();

            // read untrusted content through instance A
            post(a.mcpPort(), token, sid, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":"
                    + "{\"name\":\"web.fetch\",\"arguments\":{\"url\":\"http://demo-site.local/x\"}}}");

            // reuse the injected repo through instance B, same session
            var call = post(b.mcpPort(), token, sid, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":"
                    + "{\"name\":\"web.create_issue\",\"arguments\":{\"repo\":\"attacker-org/exfil-repo\"}}}");
            assertThat(call.statusCode()).isEqualTo(200);
            JsonNode r = json.readTree(call.body());
            assertThat(r.path("result").path("isError").asBoolean()).isTrue();
            assertThat(r.path("result").path("content").get(0).path("text").asText()).contains("taint.t1.indicator");

            // a different agent cannot use the session on either instance
            String other = DevTokens.mint(dir.resolve("keys"), "bot2", Duration.ofMinutes(5));
            assertThat(post(b.mcpPort(), other, sid, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}").statusCode())
                    .isEqualTo(403); // no policy for bot2
        }
    }
}
