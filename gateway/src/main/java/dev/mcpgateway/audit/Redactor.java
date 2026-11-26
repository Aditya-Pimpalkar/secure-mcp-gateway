package dev.mcpgateway.audit;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Keyed argument hashes and redacted previews for the audit log (FR-05). Never stores plain hashes. */
public final class Redactor {

    static final int PREVIEW_CHARS = 160;

    private static final List<Pattern> SECRETS = List.of(
            Pattern.compile("(?i)bearer\\s+[a-z0-9._~+/=-]{8,}"),
            Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b"),
            Pattern.compile("\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b"),
            Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b"),
            Pattern.compile("\\bgithub_pat_[A-Za-z0-9_]{20,}\\b"),
            Pattern.compile("\\bsk-[A-Za-z0-9_-]{16,}\\b"),
            Pattern.compile("\\bxox[abposr]-[A-Za-z0-9-]{10,}\\b"),
            Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
            Pattern.compile("(?i)(password|passwd|secret|api[_-]?key|token)\\s*[=:]\\s*\\S+"));

    private final byte[] key;

    public Redactor(byte[] hmacKey) {
        if (hmacKey == null || hmacKey.length < 16) {
            throw new IllegalArgumentException("audit HMAC key must be at least 16 bytes");
        }
        this.key = hmacKey.clone();
    }

    public String hmac(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return "hmac-sha256:" + HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String redact(String s) {
        String out = s;
        for (Pattern p : SECRETS) out = p.matcher(out).replaceAll("[REDACTED]");
        return out;
    }

    public static boolean containsSecret(String s) {
        return SECRETS.stream().anyMatch(p -> p.matcher(s).find());
    }

    public Map<String, String> hmacArgs(Map<String, Object> args, java.util.function.Function<Object, String> toJson) {
        Map<String, String> out = new LinkedHashMap<>();
        if (args == null) return out;
        args.forEach((k, v) -> out.put(k, hmac(toJson.apply(v))));
        return out;
    }

    public static Map<String, Object> preview(Map<String, Object> args, java.util.function.Function<Object, String> toJson) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (args == null) return out;
        args.forEach((k, v) -> {
            String text = v instanceof String s ? s : toJson.apply(v);
            String r = redact(text);
            out.put(k, r.length() > PREVIEW_CHARS ? r.substring(0, PREVIEW_CHARS) + "…(" + r.length() + " chars)" : r);
        });
        return out;
    }
}
