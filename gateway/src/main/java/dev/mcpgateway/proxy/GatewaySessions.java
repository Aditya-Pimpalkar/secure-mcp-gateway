package dev.mcpgateway.proxy;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/** Client-facing MCP sessions. Each is bound to the agent that created it and holds lazily opened upstream sessions. */
public final class GatewaySessions {

    public static final class Session {
        final String id;
        final String agentId;
        final String protocolVersion;
        final Instant createdAt = Instant.now();
        volatile Instant lastSeen = Instant.now();
        final Map<String, UpstreamClient.Session> upstream = new ConcurrentHashMap<>();
        final ReentrantLock upstreamLock = new ReentrantLock();
        /** Which server listed each resource URI, so resources/read goes back to the same server. */
        final Map<String, String> resourceServers = new ConcurrentHashMap<>();

        Session(String id, String agentId, String protocolVersion) {
            this.id = id;
            this.agentId = agentId;
            this.protocolVersion = protocolVersion;
        }

        public String id() { return id; }
        public String agentId() { return agentId; }
        public String protocolVersion() { return protocolVersion; }
        public Instant createdAt() { return createdAt; }
        public Instant lastSeen() { return lastSeen; }
    }

    /**
     * Optional directory shared by several gateway instances, so a session opened on one instance can be used on
     * another (no sticky load balancing needed). Upstream MCP sessions are per instance and opened lazily.
     */
    public interface Directory {
        record Entry(String agentId, String protocolVersion) {}

        void put(String sessionId, Entry entry, Duration ttl);

        Optional<Entry> lookup(String sessionId, Duration ttl);

        void remove(String sessionId);
    }

    private static final SecureRandom RNG = new SecureRandom();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Duration ttl;
    private final Directory directory;

    public GatewaySessions(Duration ttl) {
        this(ttl, null);
    }

    public GatewaySessions(Duration ttl, Directory directory) {
        this.ttl = ttl;
        this.directory = directory;
    }

    public Session create(String agentId, String protocolVersion) {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        Session s = new Session("gws_" + HexFormat.of().formatHex(b), agentId, protocolVersion);
        sessions.put(s.id, s);
        if (directory != null) directory.put(s.id, new Directory.Entry(agentId, protocolVersion), ttl);
        return s;
    }

    /** Returns the session only if it exists, has not expired, and belongs to this agent. */
    public Optional<Session> get(String id, String agentId) {
        if (id == null) return Optional.empty();
        Session s = sessions.get(id);
        if (s == null && directory != null) {
            // opened on another instance: adopt it locally (the lookup also refreshes its TTL)
            Optional<Directory.Entry> e = directory.lookup(id, ttl);
            if (e.isPresent()) {
                s = sessions.computeIfAbsent(id, k -> new Session(k, e.get().agentId(), e.get().protocolVersion()));
            }
        }
        if (s == null || !s.agentId.equals(agentId)) return Optional.empty();
        if (s.lastSeen.plus(ttl).isBefore(Instant.now())) {
            sessions.remove(id);
            return Optional.empty();
        }
        s.lastSeen = Instant.now();
        return Optional.of(s);
    }

    public Optional<Session> remove(String id, String agentId) {
        Session s = sessions.get(id);
        if (s == null && directory != null) {
            Optional<Directory.Entry> e = directory.lookup(id, ttl);
            if (e.isPresent()) s = new Session(id, e.get().agentId(), e.get().protocolVersion());
        }
        if (s == null || !s.agentId.equals(agentId)) return Optional.empty();
        sessions.remove(id);
        if (directory != null) directory.remove(id);
        return Optional.of(s);
    }

    public List<Session> all() {
        return List.copyOf(sessions.values());
    }

    public List<Session> sweep() {
        Instant cutoff = Instant.now().minus(ttl);
        List<Session> expired = sessions.values().stream().filter(s -> s.lastSeen.isBefore(cutoff)).toList();
        expired.forEach(s -> sessions.remove(s.id));
        return expired;
    }
}
