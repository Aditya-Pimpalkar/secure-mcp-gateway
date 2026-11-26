package dev.mcpgateway.proxy;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Client-facing MCP sessions. Each is bound to the agent that created it and holds lazily opened upstream sessions. */
public final class GatewaySessions {

    public static final class Session {
        final String id;
        final String agentId;
        final String protocolVersion;
        final Instant createdAt = Instant.now();
        volatile Instant lastSeen = Instant.now();
        final Map<String, UpstreamClient.Session> upstream = new ConcurrentHashMap<>();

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

    private static final SecureRandom RNG = new SecureRandom();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Duration ttl;

    public GatewaySessions(Duration ttl) {
        this.ttl = ttl;
    }

    public Session create(String agentId, String protocolVersion) {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        Session s = new Session("gws_" + HexFormat.of().formatHex(b), agentId, protocolVersion);
        sessions.put(s.id, s);
        return s;
    }

    /** Returns the session only if it exists, has not expired, and belongs to this agent. */
    public Optional<Session> get(String id, String agentId) {
        if (id == null) return Optional.empty();
        Session s = sessions.get(id);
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
        if (s == null || !s.agentId.equals(agentId)) return Optional.empty();
        sessions.remove(id);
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
