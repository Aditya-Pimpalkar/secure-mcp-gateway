package dev.mcpgateway.audit;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Keyed argument hashes and redacted previews for the audit log (FR-05). Never stores plain hashes. */
public final class Redactor {

    static final int PREVIEW_CHARS = 160;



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
        return dev.mcpgateway.scan.Secrets.redact(s);
    }

    public static boolean containsSecret(String s) {
        return dev.mcpgateway.scan.Secrets.contains(s);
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
