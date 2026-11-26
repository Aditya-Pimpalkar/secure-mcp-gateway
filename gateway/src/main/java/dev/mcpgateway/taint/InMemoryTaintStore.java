package dev.mcpgateway.taint;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Single-instance taint store with a session TTL. A Redis implementation can sit behind the same interface. */
public final class InMemoryTaintStore implements TaintStore {

    static final int MAX_ENTRIES_PER_SESSION = 10_000;
    static final int MAX_SOURCES_PER_SESSION = 500;

    private static final class Session {
        final Map<String, Entry> entries = new LinkedHashMap<>();
        final List<Source> sources = new ArrayList<>();
        volatile Instant lastTouched;
    }

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Duration ttl;
    private final Clock clock;

    public InMemoryTaintStore(Duration ttl) {
        this(ttl, Clock.systemUTC());
    }

    public InMemoryTaintStore(Duration ttl, Clock clock) {
        this.ttl = ttl;
        this.clock = clock;
    }

    @Override
    public void record(String sessionId, Source source, Collection<Indicator> indicators) {
        Session s = sessions.computeIfAbsent(sessionId, k -> new Session());
        synchronized (s) {
            s.lastTouched = clock.instant();
            if (s.sources.size() < MAX_SOURCES_PER_SESSION) s.sources.add(source);
            for (Indicator i : indicators) {
                if (s.entries.size() >= MAX_ENTRIES_PER_SESSION) break;
                s.entries.putIfAbsent(IndicatorExtractor.key(i.type(), i.value()), new Entry(i, source));
            }
        }
    }

    @Override
    public SessionTaint get(String sessionId) {
        Session s = sessions.get(sessionId);
        if (s == null) return SessionTaint.CLEAN;
        synchronized (s) {
            if (expired(s)) {
                sessions.remove(sessionId, s);
                return SessionTaint.CLEAN;
            }
            s.lastTouched = clock.instant();
            return new SessionTaint(true, List.copyOf(s.sources), List.copyOf(s.entries.values()));
        }
    }

    @Override
    public void clear(String sessionId) {
        sessions.remove(sessionId);
    }

    /** Drops expired sessions; call periodically. */
    public int sweep() {
        int before = sessions.size();
        sessions.entrySet().removeIf(e -> expired(e.getValue()));
        return before - sessions.size();
    }

    private boolean expired(Session s) {
        return s.lastTouched != null && s.lastTouched.plus(ttl).isBefore(clock.instant());
    }
}
