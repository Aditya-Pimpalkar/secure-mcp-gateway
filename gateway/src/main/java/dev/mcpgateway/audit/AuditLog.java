package dev.mcpgateway.audit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Append-only, hash-chained JSONL audit log (DD-09). Each line carries {@code prev} (the previous line's hash)
 * and {@code hash} = SHA-256(prev + canonical entry). The head hash is exported to a separate file so that
 * rewriting the whole log and rebuilding the chain is detectable.
 *
 * <p>Writes use group commit: callers enqueue an entry and wait; one writer thread chains, writes and flushes
 * whatever has queued up as a batch, then releases the waiting callers. {@link #append} still returns only after
 * its entry is written, so the gateway's "audited before forwarding" guarantee holds, but concurrent callers
 * share one flush instead of convoying on a lock.
 */
public final class AuditLog implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);
    static final String GENESIS = "sha256:" + "0".repeat(64);
    static final int MAX_BATCH = 512;

    private record Pending(String canonicalEntry, CompletableFuture<Void> done) {}

    private static final Pending STOP = new Pending(null, null);

    private final ObjectMapper json;
    private final Path headFile;
    private final BufferedWriter out;
    private final LinkedBlockingQueue<Pending> queue = new LinkedBlockingQueue<>();
    private final Thread writer;
    private volatile boolean closed;
    private volatile String head;
    private volatile long count;

    public AuditLog(Path file, Path headFile, ObjectMapper json) throws IOException {
        this.json = json;
        this.headFile = headFile;
        if (file.getParent() != null) Files.createDirectories(file.getParent());
        this.head = Files.exists(file) ? lastHash(file) : GENESIS;
        this.out = Files.newBufferedWriter(file, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        // A platform thread: it does blocking file I/O in a tight loop.
        this.writer = Thread.ofPlatform().daemon().name("audit-writer").start(this::writeLoop);
    }

    /** Appends one entry and returns once it has been written and flushed. */
    public void append(DecisionRecord r) throws IOException {
        if (closed) throw new IOException("audit log is closed");
        String canonical = json.writeValueAsString(json.valueToTree(r));
        Pending p = new Pending(canonical, new CompletableFuture<>());
        queue.add(p);
        try {
            p.done().get(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while writing audit entry", e);
        } catch (ExecutionException e) {
            throw new IOException("audit write failed", e.getCause());
        } catch (java.util.concurrent.TimeoutException e) {
            throw new IOException("audit write timed out", e);
        }
    }

    private void writeLoop() {
        List<Pending> batch = new ArrayList<>(MAX_BATCH);
        while (true) {
            try {
                batch.add(queue.take());
            } catch (InterruptedException e) {
                return;
            }
            queue.drainTo(batch, MAX_BATCH - 1);
            boolean stop = batch.remove(STOP);
            if (!batch.isEmpty()) writeBatch(batch);
            batch.clear();
            if (stop) return;
        }
    }

    private void writeBatch(List<Pending> batch) {
        String h = head;
        long n = count;
        try {
            for (Pending p : batch) {
                String hash = sha256(h + p.canonicalEntry());
                // Build the line by hand so the entry bytes are exactly the canonical string that was hashed.
                out.write("{\"prev\":\"" + h + "\",\"hash\":\"" + hash + "\",\"entry\":" + p.canonicalEntry() + "}");
                out.newLine();
                h = hash;
                n++;
            }
            out.flush();
            head = h;
            count = n;
            for (Pending p : batch) p.done().complete(null);
        } catch (IOException e) {
            log.error("AUDIT WRITE FAILED for a batch of {}", batch.size(), e);
            for (Pending p : batch) p.done().completeExceptionally(e);
        }
    }

    public String head() { return head; }

    public long count() { return count; }

    /** Writes the current head hash to the head file (called on a schedule). */
    public void exportHead() {
        if (headFile == null) return;
        String h = head;
        try {
            Path tmp = headFile.resolveSibling(headFile.getFileName() + ".tmp");
            Files.writeString(tmp, Instant.now() + " " + h + System.lineSeparator(), StandardCharsets.UTF_8);
            Files.move(tmp, headFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            log.error("cannot export audit head", e);
        }
    }

    public record Verification(boolean ok, long lines, String head, String error) {}

    /** Re-computes the chain. If {@code expectedHead} is given, the log must end at or pass through it. */
    public static Verification verify(Path file, ObjectMapper json, String expectedHead) throws IOException {
        String prev = GENESIS;
        long n = 0;
        boolean sawExpected = expectedHead == null;
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (String raw : lines) {
            if (raw.isBlank()) continue;
            n++;
            JsonNode line = json.readTree(raw);
            if (!prev.equals(line.path("prev").asText())) {
                return new Verification(false, n, prev, "line " + n + ": prev does not match previous hash");
            }
            String expect = sha256(prev + json.writeValueAsString(line.get("entry")));
            if (!expect.equals(line.path("hash").asText())) {
                return new Verification(false, n, prev, "line " + n + ": hash mismatch (entry modified)");
            }
            prev = expect;
            if (prev.equals(expectedHead)) sawExpected = true;
        }
        if (!sawExpected) return new Verification(false, n, prev, "exported head hash not found in chain");
        return new Verification(true, n, prev, null);
    }

    private String lastHash(Path f) throws IOException {
        List<String> lines = Files.readAllLines(f, StandardCharsets.UTF_8);
        for (int i = lines.size() - 1; i >= 0; i--) {
            if (!lines.get(i).isBlank()) {
                count = lines.stream().filter(l -> !l.isBlank()).count();
                return json.readTree(lines.get(i)).path("hash").asText();
            }
        }
        return GENESIS;
    }

    static String sha256(String s) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        queue.add(STOP);
        try {
            writer.join(10_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        out.close();
        exportHead();
    }
}
