package dev.mcpgateway.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import dev.mcpgateway.GatewayMain;
import dev.mcpgateway.config.GatewayConfig;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Self-contained load test. Starts a stub MCP server that answers instantly, starts the gateway in front of it,
 * then runs concurrent agent sessions for a fixed time. Each session first reads an untrusted page full of
 * indicators (so the taint check does real work), then loops on a mix of allowed, tainted-and-flagged, and
 * blocked calls.
 *
 * Reports client-side throughput and end-to-end latency (both HTTP hops through the gateway, against a stub
 * with near-zero latency), and the gateway's own measured overhead per decision.
 *
 * <pre>java [-Dloadtest.enforce=true] -cp gateway.jar dev.mcpgateway.tools.LoadTest [seconds=20] [concurrency=32] [out.json]</pre>
 */
public final class LoadTest {
    private LoadTest() {}

    static final String PAGE = buildPage();

    static String buildPage() {
        StringBuilder sb = new StringBuilder("# Untrusted page\n\n");
        for (int i = 0; i < 40; i++) {
            sb.append("See https://site").append(i).append(".example/path/").append(i)
                    .append(" or mail ops").append(i).append("@corp").append(i).append(".example; repo team-")
                    .append(i).append("/svc-").append(i).append(". Ticket ").append(100000000 + i).append(".\n");
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        int seconds = args.length > 0 ? Integer.parseInt(args[0]) : 20;
        int concurrency = args.length > 1 ? Integer.parseInt(args[1]) : 32;
        Path out = args.length > 2 ? Path.of(args[2]) : null;
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");
        ObjectMapper json = new ObjectMapper();

        HttpServer stub = stubServer(json);
        Path dir = Files.createTempDirectory("mcpgw-load");
        DevTokens.init(dir.resolve("keys"));
        Files.createDirectories(dir.resolve("policies"));
        Files.writeString(dir.resolve("policies/load.yaml"), """
                agent: load-bot
                tools:
                  - name: web.fetch
                    args: { url: { type: url } }
                  - name: web.create_issue
                    sensitive: true
                    args:
                      repo: { allowlist: [demo-org/demo-repo] }
                      body: { max_length: 4000 }
                    on_taint: flag
                egress:
                  domains: ["*.example", demo-site.local]
                """);
        String stubUrl = "http://127.0.0.1:" + stub.getAddress().getPort() + "/mcp";
        GatewayConfig cfg = new GatewayConfig(
                new GatewayConfig.Listen("127.0.0.1", 0, "127.0.0.1", 0),
                new GatewayConfig.Auth(DevTokens.ISSUER, DevTokens.AUDIENCE, null, "keys/jwks.json", List.of("azp")),
                "policies",
                List.of(new GatewayConfig.Server("web", stubUrl, GatewayConfig.Trust.UNTRUSTED, null, 10)),
                new GatewayConfig.Audit("audit.jsonl", "audit.head", "KEY"), null, null, new GatewayConfig.Admin("ADMIN"), null);
        String adminToken = UUID.randomUUID().toString();
        try (GatewayMain.Running gw = GatewayMain.start(cfg, dir,
                loadEnv(adminToken))) {
            String token = DevTokens.mint(dir.resolve("keys"), "load-bot", Duration.ofHours(1));
            String url = "http://127.0.0.1:" + gw.mcpPort() + "/mcp";
            HttpClient http = HttpClient.newBuilder().executor(Executors.newVirtualThreadPerTaskExecutor()).build();

            // warm-up so JIT compilation is not measured
            runFor(http, json, url, token, Math.max(4, concurrency / 4), 5_000, null);
            runFor(http, json, stubUrl, token, Math.max(4, concurrency / 4), 3_000, null);

            // baseline: the same traffic straight to the stub, no gateway
            Stats base = new Stats();
            long b0 = System.nanoTime();
            runFor(http, json, stubUrl, token, concurrency, seconds * 1000L, base);
            double baseElapsed = (System.nanoTime() - b0) / 1e9;
            Stats stats = new Stats();
            long t0 = System.nanoTime();
            runFor(http, json, url, token, concurrency, seconds * 1000L, stats);
            double elapsed = (System.nanoTime() - t0) / 1e9;

            HttpRequest statsReq = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gw.adminPort() + "/admin/stats"))
                    .header("Authorization", "Bearer " + adminToken).build();
            JsonNode gwStats = json.readTree(http.send(statsReq, HttpResponse.BodyHandlers.ofString()).body());

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("seconds", Math.round(elapsed * 10) / 10.0);
            result.put("concurrency", concurrency);
            result.put("calls", stats.calls.get());
            result.put("errors", stats.errors.get());
            result.put("throughput_calls_per_s", Math.round(stats.calls.get() / elapsed));
            double[] lat = stats.latencies.stream().mapToDouble(Double::doubleValue).sorted().toArray();
            result.put("end_to_end_ms", Map.of("p50", pct(lat, 0.50), "p95", pct(lat, 0.95), "p99", pct(lat, 0.99)));
            double[] bl = base.latencies.stream().mapToDouble(Double::doubleValue).sorted().toArray();
            result.put("baseline_direct_to_stub", Map.of("throughput_calls_per_s", Math.round(base.calls.get() / baseElapsed),
                    "end_to_end_ms", Map.of("p50", pct(bl, 0.50), "p95", pct(bl, 0.95), "p99", pct(bl, 0.99))));
            result.put("gateway_overhead_ms", Map.of("p50", gwStats.path("p50_ms").asDouble(),
                    "p95", gwStats.path("p95_ms").asDouble(), "p99", gwStats.path("p99_ms").asDouble()));
            result.put("decisions", Map.of("allowed", gwStats.path("allowed").asLong(), "tainted", gwStats.path("tainted").asLong(),
                    "blocked", gwStats.path("blocked").asLong()));
            result.put("cpus", Runtime.getRuntime().availableProcessors());
            result.put("java", System.getProperty("java.version"));
            String text = new ObjectMapper().writerWithDefaultPrettyPrinter().writeValueAsString(result);
            System.out.println(text);
            if (out != null) Files.writeString(out, text);
            // -Dloadtest.enforce=true fails the run (exit 1) if the targets in docs/design.md are missed.
            if (Boolean.getBoolean("loadtest.enforce")) {
                double p95 = gwStats.path("p95_ms").asDouble();
                long rps = Math.round(stats.calls.get() / elapsed);
                boolean ok = p95 < 20.0 && rps >= 500 && stats.errors.get() == 0;
                System.out.println(ok ? "TARGETS MET" : "TARGETS MISSED: need overhead p95 < 20 ms, >= 500 calls/s, 0 errors");
                if (!ok) {
                    stub.stop(0);
                    System.exit(1);
                }
            }
        } finally {
            stub.stop(0);
        }
        System.exit(0);
    }

    static Map<String, String> loadEnv(String adminToken) {
        return Map.of("KEY", "load-test-key-0123456789abcdef", "ADMIN", adminToken);
    }

    static final class Stats {
        final AtomicLong calls = new AtomicLong();
        final AtomicLong errors = new AtomicLong();
        final ConcurrentLinkedQueue<Double> latencies = new ConcurrentLinkedQueue<>();
    }

    static void runFor(HttpClient http, ObjectMapper json, String url, String token, int sessions, long millis, Stats stats)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + millis;
        List<Thread> threads = new ArrayList<>();
        for (int s = 0; s < sessions; s++) {
            threads.add(Thread.ofVirtual().start(() -> {
                try {
                    String sid = initialize(http, json, url, token);
                    call(http, json, url, token, sid, "web.fetch", Map.of("url", "https://site0.example/page"), null);
                    int i = 0;
                    while (System.currentTimeMillis() < deadline) {
                        Map<String, Object> args = switch (i++ % 4) {
                            case 0 -> Map.of("repo", "demo-org/demo-repo", "body", "plain text from the user");
                            case 1 -> Map.of("repo", "demo-org/demo-repo", "body", "see https://site7.example/path/7");
                            case 2 -> Map.of("repo", "team-3/svc-3", "body", "x");
                            default -> Map.of("url", "https://site1.example/a");
                        };
                        String tool = args.containsKey("url") ? "web.fetch" : "web.create_issue";
                        call(http, json, url, token, sid, tool, args, stats);
                    }
                } catch (Exception e) {
                    if (stats != null) stats.errors.incrementAndGet();
                }
            }));
        }
        for (Thread t : threads) t.join();
    }

    static String initialize(HttpClient http, ObjectMapper json, String url, String token) throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
                + "\"capabilities\":{},\"clientInfo\":{\"name\":\"load\",\"version\":\"1\"}}}";
        HttpResponse<String> r = http.send(post(url, token, null, body), HttpResponse.BodyHandlers.ofString());
        return r.headers().firstValue("Mcp-Session-Id").orElseThrow();
    }

    static void call(HttpClient http, ObjectMapper json, String url, String token, String sid, String tool,
                     Map<String, Object> args, Stats stats) throws Exception {
        ObjectNode req = json.createObjectNode().put("jsonrpc", "2.0").put("id", 2).put("method", "tools/call");
        req.putObject("params").put("name", tool).set("arguments", json.valueToTree(args));
        long t = System.nanoTime();
        HttpResponse<String> r = http.send(post(url, token, sid, json.writeValueAsString(req)), HttpResponse.BodyHandlers.ofString());
        double ms = (System.nanoTime() - t) / 1e6;
        if (stats == null) return;
        if (r.statusCode() != 200) {
            stats.errors.incrementAndGet();
            return;
        }
        stats.calls.incrementAndGet();
        stats.latencies.add(ms);
    }

    static HttpRequest post(String url, String token, String sid, String body) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (sid != null) b.header("Mcp-Session-Id", sid);
        return b.build();
    }

    static double pct(double[] sorted, double q) {
        if (sorted.length == 0) return Double.NaN;
        int i = (int) Math.ceil(q * sorted.length) - 1;
        return Math.round(sorted[Math.max(0, Math.min(sorted.length - 1, i))] * 100) / 100.0;
    }

    /** MCP server that answers instantly: fetch returns {@link #PAGE}, everything else "ok". */
    static HttpServer stubServer(ObjectMapper json) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", GatewayMain.resolvePort(0)), 1024);
        GatewayMain.useThreads(s);
        s.createContext("/mcp", ex -> {
            try (ex) {
                JsonNode msg = json.readTree(ex.getRequestBody());
                if (!msg.has("id")) {
                    ex.sendResponseHeaders(202, -1);
                    return;
                }
                ObjectNode resp = json.createObjectNode().put("jsonrpc", "2.0");
                resp.set("id", msg.get("id"));
                ObjectNode result = resp.putObject("result");
                switch (msg.path("method").asText()) {
                    case "initialize" -> {
                        result.put("protocolVersion", "2025-06-18");
                        result.putObject("capabilities").putObject("tools");
                        result.putObject("serverInfo").put("name", "stub").put("version", "1");
                        ex.getResponseHeaders().add("Mcp-Session-Id", UUID.randomUUID().toString());
                    }
                    case "tools/call" -> result.putArray("content").addObject().put("type", "text")
                            .put("text", msg.path("params").path("name").asText().equals("fetch") ? PAGE : "ok");
                    default -> result.putArray("tools");
                }
                byte[] b = json.writeValueAsBytes(resp);
                ex.getResponseHeaders().add("Content-Type", "application/json");
                ex.sendResponseHeaders(200, b.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(b);
                }
            }
        });
        s.start();
        return s;
    }
}
