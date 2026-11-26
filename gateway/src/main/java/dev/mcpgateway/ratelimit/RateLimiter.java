package dev.mcpgateway.ratelimit;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Sliding one-minute window per agent (FR-17). */
public final class RateLimiter {
    private final Map<String, Deque<Long>> windows = new ConcurrentHashMap<>();
    private final Clock clock;

    public RateLimiter() { this(Clock.systemUTC()); }

    public RateLimiter(Clock clock) { this.clock = clock; }

    /** Records a call and returns true if it is within {@code perMinute}. A limit of 0 or less means unlimited. */
    public boolean tryAcquire(String agent, int perMinute) {
        if (perMinute <= 0) return true;
        long now = clock.millis();
        Deque<Long> w = windows.computeIfAbsent(agent, k -> new ArrayDeque<>());
        synchronized (w) {
            while (!w.isEmpty() && w.peekFirst() <= now - 60_000) w.pollFirst();
            if (w.size() >= perMinute) return false;
            w.addLast(now);
            return true;
        }
    }
}
