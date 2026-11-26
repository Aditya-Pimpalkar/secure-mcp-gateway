package dev.mcpgateway.approval;

import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Holds risky calls for a human decision (FR-11, DD-12). The caller blocks (on a virtual thread)
 * until someone approves or rejects, or the timeout passes, which counts as rejected.
 */
public final class ApprovalService {

    public enum Outcome { APPROVED, REJECTED, TIMED_OUT }

    public record Verdict(Outcome outcome, String by, String reason) {}

    public record Pending(String id, String agent, String sessionId, String tool, Map<String, Object> argsPreview,
                          String reason, String ruleId, Instant createdAt, Instant expiresAt) {}

    private record Held(Pending pending, CompletableFuture<Verdict> future) {}

    private final Map<String, Held> queue = new ConcurrentHashMap<>();

    public Pending hold(String agent, String sessionId, String tool, Map<String, Object> argsPreview,
                        String reason, String ruleId, Duration timeout) {
        Instant now = Instant.now();
        Pending p = new Pending("apr_" + UUID.randomUUID().toString().substring(0, 8), agent, sessionId, tool,
                argsPreview, reason, ruleId, now, now.plus(timeout));
        queue.put(p.id(), new Held(p, new CompletableFuture<>()));
        return p;
    }

    /** Blocks until a verdict or timeout. Always removes the entry. */
    public Verdict await(String id) {
        Held h = queue.get(id);
        if (h == null) return new Verdict(Outcome.REJECTED, "gateway", "unknown approval id");
        long ms = Math.max(0, Duration.between(Instant.now(), h.pending().expiresAt()).toMillis());
        try {
            return h.future().get(ms, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            return new Verdict(Outcome.TIMED_OUT, "gateway", "no decision before timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Verdict(Outcome.REJECTED, "gateway", "interrupted");
        } catch (ExecutionException e) {
            return new Verdict(Outcome.REJECTED, "gateway", "error: " + e.getCause());
        } finally {
            queue.remove(id);
        }
    }

    public boolean decide(String id, boolean approve, String by, String reason) {
        Held h = queue.get(id);
        if (h == null) return false;
        return h.future().complete(new Verdict(approve ? Outcome.APPROVED : Outcome.REJECTED, by, reason));
    }

    public List<Pending> pending() {
        return queue.values().stream().map(Held::pending).sorted(Comparator.comparing(Pending::createdAt)).toList();
    }

    public Optional<Pending> get(String id) {
        return Optional.ofNullable(queue.get(id)).map(Held::pending);
    }
}
