package dev.mcpgateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.sun.net.httpserver.HttpServer;
import dev.mcpgateway.admin.AdminApi;
import dev.mcpgateway.approval.ApprovalService;
import dev.mcpgateway.audit.AuditLog;
import dev.mcpgateway.audit.DecisionFeed;
import dev.mcpgateway.audit.Redactor;
import dev.mcpgateway.auth.JwtAuthenticator;
import dev.mcpgateway.config.GatewayConfig;
import dev.mcpgateway.pinning.DescriptionPinStore;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.policy.PolicyStore;
import dev.mcpgateway.proxy.Gateway;
import dev.mcpgateway.proxy.GatewaySessions;
import dev.mcpgateway.proxy.McpHttpHandler;
import dev.mcpgateway.proxy.RedisSessionDirectory;
import dev.mcpgateway.proxy.UpstreamClient;
import dev.mcpgateway.ratelimit.RateLimiter;
import dev.mcpgateway.taint.InMemoryTaintStore;
import dev.mcpgateway.taint.RedisTaintStore;
import dev.mcpgateway.taint.TaintStore;
import dev.mcpgateway.taint.TaintChecker;
import dev.mcpgateway.telemetry.Telemetry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Wires the gateway together and starts the MCP and admin listeners. */
public final class GatewayMain {
    private static final Logger log = LoggerFactory.getLogger(GatewayMain.class);

    public record Running(HttpServer mcp, HttpServer admin, Gateway gateway, PolicyStore policies, AuditLog audit,
                          ScheduledExecutorService scheduler) implements AutoCloseable {
        public int mcpPort() { return mcp.getAddress().getPort(); }
        public int adminPort() { return admin == null ? -1 : admin.getAddress().getPort(); }

        @Override
        public void close() throws Exception {
            mcp.stop(0);
            if (admin != null) admin.stop(0);
            scheduler.shutdownNow();
            policies.close();
            audit.close();
        }
    }

    public static void main(String[] args) throws Exception {
        Path configPath = Path.of(args.length > 0 ? args[0] : "config/gateway.yaml").toAbsolutePath();
        Map<String, String> env = System.getenv();
        Running r = start(GatewayConfig.load(configPath), configPath.getParent(), env);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                r.close();
            } catch (Exception ignored) {
                // exiting
            }
        }));
        log.info("Secure MCP Gateway listening: MCP on :{}/mcp, admin on :{}", r.mcpPort(), r.adminPort());
    }

    /**
     * Jetty (the registered HttpServer provider) runs handlers on its own QueuedThreadPool and must keep it:
     * handing it a virtual-thread-per-task executor stops its connector from starting. The JDK's built-in
     * server, if Jetty is absent, gets virtual threads.
     */
    public static void useThreads(HttpServer server) {
        if (!server.getClass().getName().startsWith("org.eclipse.jetty")) {
            server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        }
    }

    /**
     * Port 0 means "any free port". Picked up front because the Jetty-backed HttpServer does not report the
     * bound port when asked to bind port 0.
     */
    public static int resolvePort(int port) throws java.io.IOException {
        if (port != 0) return port;
        try (java.net.ServerSocket s = new java.net.ServerSocket(0)) {
            s.setReuseAddress(true);
            return s.getLocalPort();
        }
    }

    public static ObjectMapper objectMapper() {
        return new ObjectMapper().registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }

    public static Running start(GatewayConfig cfg, Path baseDir, Map<String, String> env) throws Exception {
        ObjectMapper json = objectMapper();

        // Policies: an empty or invalid set means every call is denied.
        PolicyStore policies = new PolicyStore(baseDir.resolve(cfg.policiesDir()).normalize());
        if (!policies.reload()) log.error("starting with NO valid policies: all calls will be denied");
        policies.watch();

        // Audit log and HMAC key (fail closed: no key, no start, unless explicitly in dev mode).
        String keyEnv = cfg.audit() == null || cfg.audit().hmacKeyEnv() == null ? "GATEWAY_AUDIT_HMAC_KEY" : cfg.audit().hmacKeyEnv();
        String key = env.get(keyEnv);
        if (key == null || key.isBlank()) {
            if (!"1".equals(env.get("GATEWAY_DEV"))) {
                throw new IllegalStateException(keyEnv + " is not set (set GATEWAY_DEV=1 to use an ephemeral dev key)");
            }
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            key = HexFormat.of().formatHex(b);
            log.warn("using an ephemeral audit HMAC key (dev mode); argument hashes will not be comparable across restarts");
        }
        String auditFile = cfg.audit() == null || cfg.audit().file() == null ? "data/audit.jsonl" : cfg.audit().file();
        String headFile = cfg.audit() == null || cfg.audit().headFile() == null ? "data/audit.head" : cfg.audit().headFile();
        AuditLog audit = new AuditLog(baseDir.resolve(auditFile).normalize(), baseDir.resolve(headFile).normalize(), json);

        // Identity
        GatewayConfig.Auth a = cfg.auth();
        JwtAuthenticator auth = a.jwksUrl() != null && !a.jwksUrl().isBlank()
                ? JwtAuthenticator.fromJwksUrl(a.jwksUrl(), a.issuer(), a.audience(), a.claims())
                : JwtAuthenticator.fromJwksFile(baseDir.resolve(a.jwksFile()).normalize(), a.issuer(), a.audience(), a.claims());

        // Upstream MCP servers
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .executor(Executors.newVirtualThreadPerTaskExecutor()).build();
        Map<String, UpstreamClient> upstreams = new LinkedHashMap<>();
        for (GatewayConfig.Server s : cfg.servers()) upstreams.put(s.name(), new UpstreamClient(s, http, json));

        int ttl = cfg.taint() == null ? 60 : cfg.taint().ttl();
        TaintStore taint;
        InMemoryTaintStore memoryTaint = null;
        if (cfg.taint() != null && cfg.taint().redis()) {
            RedisTaintStore r = new RedisTaintStore(cfg.taint().redisUrl(), cfg.taint().redisPrefix(), Duration.ofMinutes(ttl));
            r.ping(); // fail at startup, not on the first call
            taint = r;
            log.info("taint store: redis");
        } else {
            taint = memoryTaint = new InMemoryTaintStore(Duration.ofMinutes(ttl));
            log.info("taint store: in memory (single instance)");
        }
        boolean shared = cfg.taint() != null && cfg.taint().redis();
        GatewaySessions sessions = new GatewaySessions(Duration.ofMinutes(ttl),
                shared ? new RedisSessionDirectory(cfg.taint().redisUrl(), null) : null);
        DecisionFeed feed = new DecisionFeed(5000);
        ApprovalService approvals = new ApprovalService();
        DescriptionPinStore pins = new DescriptionPinStore(cfg.pinsFile() == null ? null : baseDir.resolve(cfg.pinsFile()).normalize());

        GatewayConfig.Scanning scan = cfg.scanning() == null ? new GatewayConfig.Scanning(null, null, null, null, null, null) : cfg.scanning();
        dev.mcpgateway.scan.InjectionClassifier classifier = switch (scan.classifierType()) {
            case "http" -> new dev.mcpgateway.scan.HttpClassifier(scan.url(), Duration.ofMillis(scan.timeout()));
            case "none" -> null;
            default -> new dev.mcpgateway.scan.HeuristicClassifier();
        };
        log.info("output scanning: classifier {}, cutoff {}, first-sight description scan: {}",
                classifier == null ? "none" : classifier.name(), scan.cutoff(), scan.descriptionAction());
        Gateway gateway = new Gateway(new Gateway.Deps(json, new PolicyEngine(), taint, new TaintChecker(), approvals, pins,
                new RateLimiter(), audit, feed, Telemetry.fromEnvironment(), new Redactor(key.getBytes(StandardCharsets.UTF_8)),
                upstreams, new dev.mcpgateway.scan.OutputScanner(classifier, scan.cutoff(), scan.failClosed(), json),
                dev.mcpgateway.scan.DescriptionScanner.heuristic(), scan.descriptionAction()));

        GatewayConfig.Listen l = cfg.listen() == null ? new GatewayConfig.Listen("0.0.0.0", 8080, "127.0.0.1", 8081) : cfg.listen();
        String host = l.host() == null ? "0.0.0.0" : l.host();
        HttpServer mcp = HttpServer.create(new InetSocketAddress(host, resolvePort(l.port())), 512);
        useThreads(mcp);
        String metadataPath = "/.well-known/oauth-protected-resource";
        mcp.createContext("/mcp", new McpHttpHandler(gateway, auth, policies, sessions, json, metadataPath));
        mcp.createContext(metadataPath, ex -> {
            byte[] b = json.writeValueAsBytes(Map.of("resource", a.audience(), "authorization_servers", java.util.List.of(a.issuer()),
                    "bearer_methods_supported", java.util.List.of("header")));
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        mcp.createContext("/healthz", ex -> {
            boolean ok = !policies.snapshot().policies().isEmpty();
            byte[] b = (ok ? "ok" : "no policies").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(ok ? 200 : 503, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        mcp.start();

        HttpServer admin = null;
        String adminTokenEnv = cfg.admin() == null || cfg.admin().tokenEnv() == null ? "GATEWAY_ADMIN_TOKEN" : cfg.admin().tokenEnv();
        String adminToken = env.get(adminTokenEnv);
        if (adminToken != null && adminToken.length() >= 16) {
            admin = HttpServer.create(new InetSocketAddress(l.adminHost() == null ? "127.0.0.1" : l.adminHost(), resolvePort(l.adminPort())), 64);
            useThreads(admin);
            admin.createContext("/admin", new AdminApi(json, feed, approvals, policies, sessions, taint, pins, audit, gateway, adminToken,
                "1".equals(env.get("GATEWAY_POLICY_EDITS"))));
            admin.start();
        } else {
            log.warn("{} not set (or shorter than 16 chars): admin API and dashboard disabled", adminTokenEnv);
        }

        InMemoryTaintStore finalMemoryTaint = memoryTaint;
        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().factory());
        scheduler.scheduleAtFixedRate(audit::exportHead, 1, 60, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(() -> {
            if (finalMemoryTaint != null) finalMemoryTaint.sweep();
            sessions.sweep().forEach(gateway::closeSession);
        }, 1, 1, TimeUnit.MINUTES);

        return new Running(mcp, admin, gateway, policies, audit, scheduler);
    }
}
