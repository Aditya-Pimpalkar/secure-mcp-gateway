package dev.mcpgateway.proxy;

import redis.clients.jedis.RedisClient;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;

/** Session directory in Redis: {@code <prefix><session>} is a hash of agent and protocol version, with a TTL. */
public final class RedisSessionDirectory implements GatewaySessions.Directory, AutoCloseable {
    private final RedisClient redis;
    private final String prefix;

    public RedisSessionDirectory(String redisUrl, String prefix) {
        this.redis = RedisClient.builder().fromURI(redisUrl).build();
        this.prefix = prefix == null || prefix.isBlank() ? "mcpgw:session:" : prefix;
    }

    @Override
    public void put(String sessionId, Entry entry, Duration ttl) {
        String k = prefix + sessionId;
        redis.hset(k, Map.of("agent", entry.agentId(), "protocolVersion", entry.protocolVersion()));
        redis.expire(k, Math.max(1, ttl.toSeconds()));
    }

    @Override
    public Optional<Entry> lookup(String sessionId, Duration ttl) {
        String k = prefix + sessionId;
        Map<String, String> m = redis.hgetAll(k);
        if (m == null || !m.containsKey("agent")) return Optional.empty();
        redis.expire(k, Math.max(1, ttl.toSeconds()));
        return Optional.of(new Entry(m.get("agent"), m.getOrDefault("protocolVersion", "2025-06-18")));
    }

    @Override
    public void remove(String sessionId) {
        redis.del(prefix + sessionId);
    }

    @Override
    public void close() {
        redis.close();
    }
}
