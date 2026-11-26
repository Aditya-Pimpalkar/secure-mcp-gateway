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
import java.util.HexFormat;
import java.util.List;

/**
 * Append-only, hash-chained JSONL audit log (DD-09). Each line carries {@code prev} (the previous line's hash)
 * and {@code hash} = SHA-256(prev + canonical entry). The head hash is exported to a separate file so that
 * rewriting the whole log and rebuilding the chain is detectable.
 */
public final class AuditLog implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);
    static final String GENESIS = "sha256:" + "0".repeat(64);

    private final ObjectMapper json;
    private final Path file;
    private final Path headFile;
    private final BufferedWriter out;
    private String head;
    private long count;

    public AuditLog(Path file, Path headFile, ObjectMapper json) throws IOException {
        this.json = json;
        this.file = file;
        this.headFile = headFile;
        if (file.getParent() != null) Files.createDirectories(file.getParent());
        this.head = Files.exists(file) ? lastHash(file) : GENESIS;
        this.out = Files.newBufferedWriter(file, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    public synchronized void append(DecisionRecord r) throws IOException {
        ObjectNode entry = json.valueToTree(r);
        String canonical = json.writeValueAsString(entry);
        String hash = sha256(head + canonical);
        ObjectNode line = json.createObjectNode();
        line.put("prev", head);
        line.put("hash", hash);
        line.set("entry", entry);
        out.write(json.writeValueAsString(line));
        out.newLine();
        out.flush();
        head = hash;
        count++;
    }

    public synchronized String head() { return head; }

    public synchronized long count() { return count; }

    /** Writes the current head hash to the head file (called on a schedule). */
    public void exportHead() {
        if (headFile == null) return;
        String h;
        synchronized (this) { h = head; }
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
    public synchronized void close() throws IOException {
        out.close();
        exportHead();
    }
}
