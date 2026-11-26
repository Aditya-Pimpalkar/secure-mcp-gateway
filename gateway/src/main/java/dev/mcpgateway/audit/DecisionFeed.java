package dev.mcpgateway.audit;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** In-memory ring buffer of recent decisions for the dashboard. The audit log is the record of truth. */
public final class DecisionFeed {
    private final int capacity;
    private final Deque<DecisionRecord> items = new ArrayDeque<>();
    private final Map<String, DecisionRecord> byId = new LinkedHashMap<>();
    private final double[] latencies = new double[4096];
    private int latencyCount;
    private int latencyPos;
    private final Map<DecisionRecord.Decision, Long> counts = new LinkedHashMap<>();

    public DecisionFeed(int capacity) {
        this.capacity = capacity;
        for (DecisionRecord.Decision d : DecisionRecord.Decision.values()) counts.put(d, 0L);
    }

    /** Adds or replaces (same id) a record. Counters only count final decisions. */
    public synchronized void put(DecisionRecord r) {
        DecisionRecord old = byId.put(r.id(), r);
        if (old != null) {
            items.remove(old);
        } else if (items.size() >= capacity) {
            DecisionRecord evicted = items.pollFirst();
            if (evicted != null) byId.remove(evicted.id());
        }
        items.addLast(r);
        if (r.decision() != DecisionRecord.Decision.PENDING) {
            counts.merge(r.decision(), 1L, Long::sum);
            if (r.gatewayMs() != null) {
                latencies[latencyPos] = r.gatewayMs();
                latencyPos = (latencyPos + 1) % latencies.length;
                latencyCount = Math.min(latencyCount + 1, latencies.length);
            }
        }
    }

    public synchronized List<DecisionRecord> recent(int limit, Predicate<DecisionRecord> filter) {
        List<DecisionRecord> out = new ArrayList<>();
        var it = items.descendingIterator();
        while (it.hasNext() && out.size() < limit) {
            DecisionRecord r = it.next();
            if (filter.test(r)) out.add(r);
        }
        return out;
    }

    public synchronized List<DecisionRecord> forSession(String sessionId) {
        return items.stream().filter(r -> sessionId.equals(r.sessionId())).toList();
    }

    public synchronized Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        counts.forEach((k, v) -> m.put(k.name().toLowerCase(), v));
        long pending = items.stream().filter(r -> r.decision() == DecisionRecord.Decision.PENDING).count();
        m.put("pending", pending);
        m.put("p50_ms", percentile(0.50));
        m.put("p95_ms", percentile(0.95));
        m.put("p99_ms", percentile(0.99));
        return m;
    }

    private Double percentile(double q) {
        if (latencyCount == 0) return null;
        double[] copy = Arrays.copyOf(latencies, latencyCount);
        Arrays.sort(copy);
        int idx = (int) Math.ceil(q * copy.length) - 1;
        return Math.round(copy[Math.max(0, idx)] * 100.0) / 100.0;
    }
}
