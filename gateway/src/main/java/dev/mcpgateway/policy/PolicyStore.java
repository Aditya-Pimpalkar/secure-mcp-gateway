package dev.mcpgateway.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.ClosedWatchServiceException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Holds the active policy set and swaps it atomically on reload (FR-18).
 * If a reload fails validation the previous set stays active. If the first load fails,
 * the store is empty and every call is denied (fail closed, DD-05).
 */
public final class PolicyStore implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(PolicyStore.class);

    public record Snapshot(Map<String, Policy> policies, Instant loadedAt, List<String> lastErrors) {}

    private final Path dir;
    private final AtomicReference<Snapshot> current = new AtomicReference<>(new Snapshot(Map.of(), Instant.EPOCH, List.of("not loaded")));
    private volatile WatchService watcher;

    public PolicyStore(Path dir) {
        this.dir = dir;
    }

    /** Builds a store from an in-memory set (used by tests). */
    public static PolicyStore of(Map<String, Policy> policies) {
        PolicyStore s = new PolicyStore(null);
        s.current.set(new Snapshot(Map.copyOf(policies), Instant.now(), List.of()));
        return s;
    }

    /** Reloads from disk. Returns true if the new set is now active. */
    public synchronized boolean reload() {
        try {
            Map<String, Policy> loaded = PolicyLoader.loadDirectory(dir);
            current.set(new Snapshot(loaded, Instant.now(), List.of()));
            log.info("policy set loaded: {} agent(s) {}", loaded.size(), loaded.keySet());
            return true;
        } catch (PolicyValidationException e) {
            Snapshot old = current.get();
            current.set(new Snapshot(old.policies(), old.loadedAt(), e.errors()));
            log.error("policy reload rejected, keeping previous set ({} agent(s)): {}", old.policies().size(), e.errors());
            return false;
        }
    }

    public Optional<Policy> forAgent(String agentId) {
        return Optional.ofNullable(current.get().policies().get(agentId));
    }

    public Snapshot snapshot() { return current.get(); }

    /** True if this store reads a directory (so it can be edited). */
    public boolean editable() { return dir != null; }

    /** The file text behind an agent's active policy, if it came from disk. */
    public Optional<String> sourceText(String agentId) {
        Policy p = current.get().policies().get(agentId);
        if (p == null || dir == null || p.source() == null) return Optional.empty();
        try {
            return Optional.of(Files.readString(dir.resolve(p.source()), StandardCharsets.UTF_8));
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /**
     * Saves one policy document (local edits from the dashboard playground) and reloads. The text is validated
     * first; it replaces the file of the agent's current policy, or becomes {@code <agent>.yaml} for a new agent.
     * If the reloaded set is invalid the old file is put back. Returns the errors, empty on success.
     */
    public synchronized List<String> write(String yaml) {
        if (dir == null) return List.of("policies are not loaded from a directory");
        Policy parsed;
        try {
            parsed = PolicyLoader.parse(yaml, "playground");
        } catch (PolicyValidationException e) {
            return e.errors();
        }
        Policy existing = current.get().policies().get(parsed.agent());
        Path target = existing != null && existing.source() != null
                ? dir.resolve(existing.source()).normalize()
                : dir.resolve(parsed.agent() + ".yaml").normalize();
        if (!target.getParent().equals(dir.normalize())) return List.of("refusing to write outside the policy folder");
        byte[] old = null;
        try {
            if (Files.exists(target)) {
                if (existing == null) return List.of(target.getFileName() + " already exists and holds another policy");
                old = Files.readAllBytes(target);
            }
            Path tmp = Files.createTempFile(dir, ".playground-", ".tmp");
            Files.writeString(tmp, yaml, StandardCharsets.UTF_8);
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            return List.of("cannot write " + target.getFileName() + ": " + e.getMessage());
        }
        if (reload()) return List.of();
        List<String> errors = current.get().lastErrors();
        try {
            if (old != null) Files.write(target, old);
            else Files.deleteIfExists(target);
        } catch (IOException e) {
            log.error("could not restore {} after a rejected edit", target, e);
        }
        reload();
        return errors;
    }

    /** Watches the policy directory and reloads on change. */
    public void watch() throws IOException {
        if (dir == null) return;
        watcher = FileSystems.getDefault().newWatchService();
        dir.register(watcher, StandardWatchEventKinds.ENTRY_CREATE, StandardWatchEventKinds.ENTRY_MODIFY,
                StandardWatchEventKinds.ENTRY_DELETE);
        Thread.ofVirtual().name("policy-watcher").start(() -> {
            try {
                while (true) {
                    WatchKey key = watcher.take();
                    // Debounce: editors write files in several steps.
                    Thread.sleep(200);
                    key.pollEvents();
                    reload();
                    if (!key.reset()) break;
                }
            } catch (InterruptedException | ClosedWatchServiceException ignored) {
                // shutting down
            }
        });
    }

    @Override
    public void close() throws IOException {
        if (watcher != null) watcher.close();
    }
}
