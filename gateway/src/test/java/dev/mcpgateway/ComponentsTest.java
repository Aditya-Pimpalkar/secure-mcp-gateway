package dev.mcpgateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.mcpgateway.approval.ApprovalService;
import dev.mcpgateway.audit.AuditLog;
import dev.mcpgateway.audit.DecisionFeed;
import dev.mcpgateway.audit.DecisionRecord;
import dev.mcpgateway.audit.Redactor;
import dev.mcpgateway.config.GatewayConfig;
import dev.mcpgateway.ratelimit.RateLimiter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ComponentsTest {

    @TempDir
    Path dir;

    final ObjectMapper json = GatewayMain.objectMapper();

    static DecisionRecord rec(String id, DecisionRecord.Decision d, double ms) {
        return new DecisionRecord(id, Instant.now().toString(), "a", "s", "tools/call", "x.y", "x", d, "r", "why", "v1",
                null, Map.of(), Map.of(), ms, null, null, null);
    }

    @Test
    void auditChainDetectsTampering() throws Exception {
        Path f = dir.resolve("audit.jsonl");
        try (AuditLog log = new AuditLog(f, dir.resolve("head"), json)) {
            for (int i = 0; i < 5; i++) log.append(rec("d" + i, DecisionRecord.Decision.ALLOWED, 1));
        }
        assertThat(AuditLog.verify(f, json, null).ok()).isTrue();
        String head = Files.readString(dir.resolve("head")).trim().split("\\s+")[1];
        assertThat(AuditLog.verify(f, json, head).ok()).isTrue();

        // reopening continues the chain
        try (AuditLog log = new AuditLog(f, dir.resolve("head"), json)) {
            assertThat(log.count()).isEqualTo(5);
            log.append(rec("d5", DecisionRecord.Decision.BLOCKED, 1));
        }
        assertThat(AuditLog.verify(f, json, head).ok()).isTrue();

        List<String> lines = Files.readAllLines(f);
        lines.set(2, lines.get(2).replace("\"ALLOWED\"", "\"BLOCKED\""));
        Files.write(f, lines);
        AuditLog.Verification v = AuditLog.verify(f, json, null);
        assertThat(v.ok()).isFalse();
        assertThat(v.error()).contains("line 3");

        // truncating and rebuilding is caught by the exported head
        Files.write(f, List.of());
        assertThat(AuditLog.verify(f, json, head).ok()).isFalse();
    }

    @Test
    void redactorKeysHashesAndHidesSecrets() {
        Redactor r = new Redactor("0123456789abcdef".getBytes());
        Redactor other = new Redactor("fedcba9876543210".getBytes());
        assertThat(r.hmac("x")).startsWith("hmac-sha256:").isNotEqualTo(other.hmac("x")).isEqualTo(r.hmac("x"));
        assertThatThrownBy(() -> new Redactor("short".getBytes())).isInstanceOf(IllegalArgumentException.class);
        assertThat(Redactor.redact("token ghp_abcdefghijklmnopqrstuvwxyz0123 ok")).isEqualTo("token [REDACTED] ok");
        assertThat(Redactor.redact("Authorization: Bearer abc.def.ghijkl")).contains("[REDACTED]");
        assertThat(Redactor.redact("password=hunter2")).isEqualTo("[REDACTED]");
        assertThat(Redactor.containsSecret("sk-abcdefghijklmnop1234")).isTrue();
        assertThat(Redactor.containsSecret("hello")).isFalse();
        Map<String, Object> p = Redactor.preview(Map.of("body", "x".repeat(500), "n", 3), String::valueOf);
        assertThat((String) p.get("body")).hasSizeLessThan(200).contains("500 chars");
        assertThat(p.get("n")).isEqualTo("3");
        assertThat(r.hmacArgs(Map.of("a", "b"), String::valueOf)).containsKey("a");
    }

    @Test
    void approvalsTimeOutToRejectAndCanBeDecided() {
        ApprovalService s = new ApprovalService();
        var p = s.hold("a", "s", "t", Map.of(), "why", "rule", Duration.ofMillis(100));
        assertThat(s.pending()).hasSize(1);
        assertThat(s.await(p.id()).outcome()).isEqualTo(ApprovalService.Outcome.TIMED_OUT);
        assertThat(s.pending()).isEmpty();

        var p2 = s.hold("a", "s", "t", Map.of(), "why", "rule", Duration.ofSeconds(5));
        CompletableFuture.runAsync(() -> s.decide(p2.id(), true, "me", "ok"));
        var v = s.await(p2.id());
        assertThat(v.outcome()).isEqualTo(ApprovalService.Outcome.APPROVED);
        assertThat(v.by()).isEqualTo("me");
        assertThat(s.decide("nope", true, "me", "")).isFalse();
        assertThat(s.await("nope").outcome()).isEqualTo(ApprovalService.Outcome.REJECTED);
    }

    @Test
    void rateLimiterSlidesWindow() {
        long[] now = {0};
        Clock c = new Clock() {
            public ZoneOffset getZone() { return ZoneOffset.UTC; }
            public Clock withZone(java.time.ZoneId z) { return this; }
            public Instant instant() { return Instant.ofEpochMilli(now[0]); }
            public long millis() { return now[0]; }
        };
        RateLimiter r = new RateLimiter(c);
        assertThat(r.tryAcquire("a", 2)).isTrue();
        assertThat(r.tryAcquire("a", 2)).isTrue();
        assertThat(r.tryAcquire("a", 2)).isFalse();
        assertThat(r.tryAcquire("b", 2)).isTrue();
        now[0] = 60_001;
        assertThat(r.tryAcquire("a", 2)).isTrue();
        assertThat(r.tryAcquire("a", 0)).isTrue();
    }

    @Test
    void feedComputesStats() {
        DecisionFeed f = new DecisionFeed(3);
        for (int i = 1; i <= 5; i++) f.put(rec("d" + i, DecisionRecord.Decision.ALLOWED, i));
        f.put(rec("p", DecisionRecord.Decision.PENDING, 0));
        assertThat(f.recent(10, x -> true)).hasSize(3);
        assertThat(f.stats()).containsEntry("allowed", 5L).containsEntry("pending", 1L).containsEntry("p95_ms", 5.0);
        f.put(rec("p", DecisionRecord.Decision.REJECTED, 1));
        assertThat(f.stats()).containsEntry("pending", 0L).containsEntry("rejected", 1L);
        assertThat(f.forSession("s")).hasSize(3);
    }

    @Test
    void configSubstitutesEnvironment() throws Exception {
        assertThat(GatewayConfig.substitute("a ${X} ${Y:-def} ${Z:-}", Map.of("X", "1"))).isEqualTo("a 1 def ");
        Path cfg = dir.resolve("g.yaml");
        Files.writeString(cfg, """
                auth: { issuer: i, audience: a, jwks_file: k.json }
                policies_dir: p
                servers: [ { name: s, url: "http://x/mcp" } ]
                """);
        GatewayConfig c = GatewayConfig.load(cfg);
        assertThat(c.servers().getFirst().untrusted()).isTrue(); // untrusted unless marked trusted
        assertThat(c.auth().claims()).contains("azp");
        Files.writeString(cfg, "auth: { issuer: i, audience: a }\npolicies_dir: p\nservers: [ { name: s, url: u } ]\n");
        assertThatThrownBy(() -> GatewayConfig.load(cfg)).hasMessageContaining("jwks");
        Files.writeString(cfg, "auth: { issuer: i, audience: a, jwks_file: k }\npolicies_dir: p\nservers: [ { name: 'a.b', url: u } ]\n");
        assertThatThrownBy(() -> GatewayConfig.load(cfg)).hasMessageContaining("server name");
    }
}
