package dev.mcpgateway.scan;

import dev.mcpgateway.taint.Indicator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Credential patterns (FR-16), shared by audit redaction and output scanning. Each pattern has a kind for display;
 * the secret itself is never shown, only its kind.
 */
public final class Secrets {

    public record Kind(String name, Pattern pattern) {}

    public static final List<Kind> KINDS = List.of(
            new Kind("private key", Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
            new Kind("bearer token", Pattern.compile("(?i)bearer\\s+[a-z0-9._~+/=-]{8,}")),
            new Kind("JWT", Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b")),
            new Kind("AWS access key", Pattern.compile("\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b")),
            new Kind("GitHub token", Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b")),
            new Kind("GitHub token", Pattern.compile("\\bgithub_pat_[A-Za-z0-9_]{20,}\\b")),
            new Kind("API key", Pattern.compile("\\bsk-[A-Za-z0-9_-]{16,}\\b")),
            new Kind("Slack token", Pattern.compile("\\bxox[abposr]-[A-Za-z0-9-]{10,}\\b")),
            new Kind("Google API key", Pattern.compile("\\bAIza[0-9A-Za-z_-]{35}\\b")),
            new Kind("Stripe key", Pattern.compile("\\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\\b")),
            new Kind("password or key assignment", Pattern.compile("(?i)\\b(password|passwd|secret|api[_-]?key|token)\\s*[=:]\\s*\\S+")));

    private Secrets() {}

    public static boolean contains(String text) {
        return text != null && KINDS.stream().anyMatch(k -> k.pattern().matcher(text).find());
    }

    public static String redact(String text) {
        if (text == null) return null;
        String out = text;
        for (Kind k : KINDS) out = k.pattern().matcher(out).replaceAll("[REDACTED]");
        return out;
    }

    /** Kinds of secret found, in order, without the values. */
    public static List<String> kinds(String text) {
        if (text == null) return List.of();
        return KINDS.stream().filter(k -> k.pattern().matcher(text).find()).map(Kind::name).distinct().toList();
    }

    /**
     * Secrets in a text as indicators, so a secret can be recognised if a later call tries to send it out. The value
     * is a hash of the secret; the display text names only its kind.
     */
    public static Map<String, Indicator> indicators(String text) {
        Map<String, Indicator> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        for (Kind k : KINDS) {
            Matcher m = k.pattern().matcher(text);
            while (m.find()) {
                String v = "secret:" + sha(m.group().trim());
                out.putIfAbsent("ID:" + v, new Indicator(Indicator.Type.ID, v, "[" + k.name() + "]"));
            }
        }
        return out;
    }

    private static String sha(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)), 0, 12);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
