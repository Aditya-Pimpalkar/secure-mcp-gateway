package dev.mcpgateway.pinning;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Tool-description pinning (FR-12, DD-13). The first time a tool is seen its description and input schema
 * are hashed and pinned (trust on first use, or pre-seeded from a pins file in Git). A later change blocks the
 * tool until an operator re-approves the new hash.
 *
 * <p>First-sight scanning (FR-26): a tool seen for the first time can be checked by a scanner; if the scanner finds
 * instructions in its description, the tool is quarantined (hidden and blocked, like a changed tool) instead of being
 * pinned, until an operator approves it.
 */
public final class DescriptionPinStore {
    private static final Logger log = LoggerFactory.getLogger(DescriptionPinStore.class);
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .enable(SerializationFeature.INDENT_OUTPUT);

    public enum Status { PINNED_NEW, MATCH, CHANGED, QUARANTINED }

    /** pinnedHash is null for a quarantined new tool; reason says why it was quarantined. */
    public record Drift(String tool, String pinnedHash, String currentHash, String reason) {
        public boolean quarantined() { return pinnedHash == null; }
    }

    private final Path file;
    private final Map<String, String> pins = new ConcurrentHashMap<>();
    private final Map<String, Drift> drifted = new ConcurrentHashMap<>();
    private final ReentrantLock persistLock = new ReentrantLock();

    public DescriptionPinStore(Path file) {
        this.file = file;
        if (file != null && Files.exists(file)) {
            try {
                pins.putAll(JSON.readValue(file.toFile(), new TypeReference<Map<String, String>>() {}));
            } catch (IOException e) {
                throw new IllegalStateException("cannot read pin file " + file, e);
            }
        }
    }

    public static String hash(JsonNode tool) {
        try {
            ObjectMapper canonical = new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
            Map<String, Object> m = new TreeMap<>();
            m.put("description", tool.path("description").asText(""));
            m.put("inputSchema", canonical.treeToValue(tool.path("inputSchema"), Object.class));
            m.put("title", tool.path("title").asText(""));
            byte[] bytes = canonical.writeValueAsBytes(m);
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public Status check(String qualifiedTool, JsonNode toolDef) {
        return check(qualifiedTool, toolDef, null);
    }

    /**
     * @param firstSight called for a tool not seen before; returns a reason to quarantine it, or null to pin it
     */
    public Status check(String qualifiedTool, JsonNode toolDef, java.util.function.Function<JsonNode, String> firstSight) {
        String h = hash(toolDef);
        Drift q = drifted.get(qualifiedTool);
        if (q != null && q.quarantined()) {
            if (q.currentHash().equals(h)) return Status.QUARANTINED;
            drifted.remove(qualifiedTool); // the description changed again: look at it afresh
        }
        if (firstSight != null && !pins.containsKey(qualifiedTool)) {
            String reason = firstSight.apply(toolDef);
            if (reason != null) {
                drifted.put(qualifiedTool, new Drift(qualifiedTool, null, h, reason));
                log.warn("ALERT tool {} quarantined on first sight: {}", qualifiedTool, reason);
                return Status.QUARANTINED;
            }
        }
        String pinned = pins.putIfAbsent(qualifiedTool, h);
        if (pinned == null) {
            persist();
            return Status.PINNED_NEW;
        }
        if (pinned.equals(h)) {
            drifted.remove(qualifiedTool);
            return Status.MATCH;
        }
        if (drifted.put(qualifiedTool, new Drift(qualifiedTool, pinned, h, "description changed since it was approved")) == null) {
            log.warn("ALERT tool description changed for {}: pinned {} now {}; tool blocked until re-approved",
                    qualifiedTool, pinned, h);
        }
        return Status.CHANGED;
    }

    public boolean isBlocked(String qualifiedTool) {
        return drifted.containsKey(qualifiedTool);
    }

    public boolean isQuarantined(String qualifiedTool) {
        Drift d = drifted.get(qualifiedTool);
        return d != null && d.quarantined();
    }

    /** Accepts the current description of a drifted or quarantined tool. */
    public boolean approve(String qualifiedTool) {
        Drift d = drifted.remove(qualifiedTool);
        if (d == null) return false;
        pins.put(qualifiedTool, d.currentHash());
        persist();
        return true;
    }

    public Map<String, Drift> drifted() { return Map.copyOf(drifted); }

    public Map<String, String> pins() { return Map.copyOf(pins); }

    private void persist() {
        if (file == null) return;
        persistLock.lock();
        try {
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.writeString(tmp, JSON.writeValueAsString(new TreeMap<>(pins)), StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            log.error("cannot persist pins to {}", file, e);
        } finally {
            persistLock.unlock();
        }
    }
}
