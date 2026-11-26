package dev.mcpgateway.taint;

import java.time.Instant;
import java.util.Collection;
import java.util.List;

/**
 * Per-session record of content read from untrusted servers (DD-08). Implementations must be fast
 * (on the hot path) and must throw rather than return empty results when unavailable, so callers fail closed.
 */
public interface TaintStore {

    /** Where an indicator came from. */
    record Source(String server, String tool, String callId, String excerpt, Instant at) {}

    record Entry(Indicator indicator, Source source) {}

    record SessionTaint(boolean tainted, List<Source> sources, Collection<Entry> entries) {
        public static final SessionTaint CLEAN = new SessionTaint(false, List.of(), List.of());
    }

    /** Marks the session tainted and records the indicators found in one untrusted tool output. */
    void record(String sessionId, Source source, Collection<Indicator> indicators) throws TaintStoreUnavailableException;

    SessionTaint get(String sessionId) throws TaintStoreUnavailableException;

    void clear(String sessionId);

    final class TaintStoreUnavailableException extends Exception {
        public TaintStoreUnavailableException(String msg, Throwable cause) { super(msg, cause); }
    }
}
