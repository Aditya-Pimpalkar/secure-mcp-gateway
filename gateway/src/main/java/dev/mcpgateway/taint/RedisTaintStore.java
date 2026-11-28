package dev.mcpgateway.taint;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import redis.clients.jedis.Pipeline;
import redis.clients.jedis.RedisClient;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Taint store shared by several gateway instances (DD-08). Per session it keeps a hash of indicators
 * ({@code <prefix><session>:ind}, field = normalized key, first source wins) and a capped list of sources
 * ({@code <prefix><session>:src}). Every write refreshes a TTL on both keys.
 *
 * <p>Fails closed: any Redis error is reported as {@link TaintStoreUnavailableException}, which makes the gateway
 * deny the call.
 */
public final class RedisTaintStore implements TaintStore, AutoCloseable {

    private static final ObjectMapper JSON = new ObjectMapper().registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .disable(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES); // Indicator.id() is derived

    private final RedisClient redis;
    private final String prefix;
    private final long ttlSeconds;

    public RedisTaintStore(String redisUrl, String prefix, Duration ttl) {
        this(RedisClient.builder().fromURI(redisUrl).build(), prefix, ttl);
    }

    RedisTaintStore(RedisClient redis, String prefix, Duration ttl) {
        this.redis = redis;
        this.prefix = prefix == null || prefix.isBlank() ? "mcpgw:taint:" : prefix;
        this.ttlSeconds = Math.max(1, ttl.toSeconds());
    }

    private String ind(String session) { return prefix + session + ":ind"; }

    private String src(String session) { return prefix + session + ":src"; }

    @Override
    public void record(String sessionId, Source source, Collection<Indicator> indicators) throws TaintStoreUnavailableException {
        try (Pipeline p = redis.pipelined()) {
            p.rpush(src(sessionId), JSON.writeValueAsString(source));
            p.ltrim(src(sessionId), -InMemoryTaintStore.MAX_SOURCES_PER_SESSION, -1);
            int n = 0;
            for (Indicator i : indicators) {
                if (n++ >= InMemoryTaintStore.MAX_ENTRIES_PER_SESSION) break;
                p.hsetnx(ind(sessionId), IndicatorExtractor.key(i.type(), i.value()), JSON.writeValueAsString(new Entry(i, source)));
            }
            p.expire(src(sessionId), ttlSeconds);
            p.expire(ind(sessionId), ttlSeconds);
            p.sync();
        } catch (Exception e) {
            throw new TaintStoreUnavailableException("redis taint store write failed: " + e.getMessage(), e);
        }
    }

    @Override
    public SessionTaint get(String sessionId) throws TaintStoreUnavailableException {
        try {
            List<String> sources = redis.lrange(src(sessionId), 0, -1);
            if (sources.isEmpty()) return SessionTaint.CLEAN;
            Map<String, String> entries = redis.hgetAll(ind(sessionId));
            List<Source> s = new ArrayList<>(sources.size());
            for (String x : sources) s.add(JSON.readValue(x, Source.class));
            List<Entry> e = new ArrayList<>(entries.size());
            for (String x : entries.values()) e.add(JSON.readValue(x, Entry.class));
            return new SessionTaint(true, List.copyOf(s), List.copyOf(e));
        } catch (Exception e) {
            throw new TaintStoreUnavailableException("redis taint store read failed: " + e.getMessage(), e);
        }
    }

    @Override
    public void clear(String sessionId) {
        try {
            redis.del(src(sessionId), ind(sessionId));
        } catch (Exception ignored) {
            // the TTL removes it anyway
        }
    }

    /** Throws if Redis cannot be reached; used at startup. */
    public void ping() {
        redis.ping();
    }

    @Override
    public void close() {
        redis.close();
    }
}
