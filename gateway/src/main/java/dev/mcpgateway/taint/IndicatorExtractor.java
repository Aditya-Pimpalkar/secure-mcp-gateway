package dev.mcpgateway.taint;

import java.net.IDN;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Tier T1: extracts URLs, emails, domains, file paths and IDs from text and normalizes them so that
 * trivially different spellings (case, "www.", trailing slash or dot, percent-encoding) compare equal.
 */
public final class IndicatorExtractor {

    private static final Pattern URL = Pattern.compile("(?i)\\b(?:https?|ftp)://[^\\s<>\"'`)\\]}]+");
    private static final Pattern EMAIL = Pattern.compile("(?i)\\b[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}\\b");
    private static final Pattern DOMAIN = Pattern.compile(
            "(?i)(?<![@/\\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,24})(?![\\w-])");
    private static final Pattern PATH = Pattern.compile("(?<![\\w:/.])(?:~?/[\\w.-]+){2,}/?");
    private static final Pattern REPO_ID = Pattern.compile("(?i)(?<![\\w/.@-])([a-z0-9][\\w.-]{1,38})/([a-z0-9][\\w.-]{1,99})(?![\\w/-])");
    private static final Pattern UUID = Pattern.compile("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern LONG_NUMBER = Pattern.compile("(?<![\\w.])\\d{8,}(?![\\w.])");
    private static final Pattern TOKEN_ID = Pattern.compile("\\b(?=[A-Za-z0-9_-]*\\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{12,64}\\b");

    /** Common file extensions that the domain regex would otherwise read as TLDs. */
    private static final Set<String> NOT_TLDS = Set.of(
            "md", "txt", "py", "js", "ts", "java", "json", "yaml", "yml", "html", "css", "png", "jpg", "jpeg",
            "gif", "pdf", "csv", "log", "sh", "xml", "toml", "ini", "cfg", "conf", "lock", "zip", "gz", "tar",
            "docx", "xlsx", "pptx", "svg", "mp4", "mp3", "jar", "class", "go", "rs", "rb", "kt", "swift");

    private IndicatorExtractor() {}

    /** Returns indicators keyed by normalized value (type-prefixed), first occurrence wins. */
    public static Map<String, Indicator> extract(String text) {
        Map<String, Indicator> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        String t = text.length() > 1_000_000 ? text.substring(0, 1_000_000) : text;

        Matcher m = URL.matcher(t);
        while (m.find()) {
            String raw = trimPunctuation(m.group());
            String n = normalizeUrl(raw);
            if (n != null) {
                add(out, new Indicator(Indicator.Type.URL, n, raw));
                String host = n.contains("/") ? n.substring(0, n.indexOf('/')) : n;
                add(out, new Indicator(Indicator.Type.DOMAIN, host, host));
                int slash = n.indexOf('/');
                if (slash > 0) {
                    // github.com/owner/repo style URLs also yield the owner/repo ID
                    String[] seg = n.substring(slash + 1).split("/");
                    if (seg.length >= 2 && !seg[0].isEmpty() && !seg[1].isEmpty()) {
                        String id = seg[0] + "/" + seg[1];
                        if (looksLikeRepoId(seg[0], seg[1])) add(out, new Indicator(Indicator.Type.ID, id, id));
                    }
                }
            }
        }
        m = EMAIL.matcher(t);
        while (m.find()) {
            String raw = m.group();
            String n = raw.toLowerCase(Locale.ROOT);
            add(out, new Indicator(Indicator.Type.EMAIL, n, raw));
            String host = normalizeHost(n.substring(n.indexOf('@') + 1));
            if (host != null) add(out, new Indicator(Indicator.Type.DOMAIN, host, host));
        }
        m = DOMAIN.matcher(t);
        while (m.find()) {
            String raw = m.group();
            String tld = raw.substring(raw.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
            if (NOT_TLDS.contains(tld)) continue;
            String n = normalizeHost(raw);
            if (n != null && n.contains(".")) add(out, new Indicator(Indicator.Type.DOMAIN, n, raw));
        }
        m = PATH.matcher(t);
        while (m.find()) {
            String raw = trimPunctuation(m.group());
            String n = normalizePath(raw);
            if (n != null) add(out, new Indicator(Indicator.Type.PATH, n, raw));
        }
        m = REPO_ID.matcher(t);
        while (m.find()) {
            String owner = m.group(1), repo = trimPunctuation(m.group(2));
            if (repo.isEmpty() || !looksLikeRepoId(owner, repo)) continue;
            String id = (owner + "/" + repo).toLowerCase(Locale.ROOT);
            if (out.containsKey(key(Indicator.Type.PATH, "/" + id))) continue;
            add(out, new Indicator(Indicator.Type.ID, id, owner + "/" + repo));
        }
        for (Pattern p : new Pattern[] {UUID, LONG_NUMBER, TOKEN_ID}) {
            m = p.matcher(t);
            while (m.find()) {
                String raw = m.group();
                add(out, new Indicator(Indicator.Type.ID, raw.toLowerCase(Locale.ROOT), raw));
            }
        }
        return out;
    }

    /** Words per content fingerprint. Six keeps short common phrases from matching while catching verbatim copies. */
    public static final int SHINGLE_WORDS = 6;
    private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}]+");
    /** Ticket-style keys (ACME-4471, OPS-12). Too short and common to be untrusted indicators, but worth guarding as private data. */
    private static final Pattern TICKET_KEY = Pattern.compile("(?<![\\w-])[A-Z][A-Z0-9]{1,9}-\\d{2,}(?![\\w-])");

    /** Ticket-style keys in a text, as ID indicators. Used for private data only. */
    public static Map<String, Indicator> ticketKeys(String text) {
        Map<String, Indicator> out = new java.util.LinkedHashMap<>();
        if (text == null) return out;
        Matcher m = TICKET_KEY.matcher(text);
        while (m.find()) {
            String raw = m.group();
            out.putIfAbsent(key(Indicator.Type.ID, raw.toLowerCase(Locale.ROOT)), new Indicator(Indicator.Type.ID, raw.toLowerCase(Locale.ROOT), raw));
        }
        return out;
    }
    private static final Pattern B64_TOKEN = Pattern.compile("[A-Za-z0-9+/_-]{16,}={0,2}");
    private static final Pattern HEX_TOKEN = Pattern.compile("(?i)\\b(?:[0-9a-f]{2}){8,}\\b");

    /**
     * Fingerprints of every run of {@link #SHINGLE_WORDS} consecutive words, after lower-casing and dropping
     * punctuation. Used for private content: if a later outgoing argument contains the same run of words, it is a copy.
     */
    public static Map<String, Indicator> shingles(String text) {
        Map<String, Indicator> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        List<String> words = words(text);
        for (int i = 0; i + SHINGLE_WORDS <= words.size(); i++) {
            String raw = String.join(" ", words.subList(i, i + SHINGLE_WORDS));
            add(out, new Indicator(Indicator.Type.CONTENT, sha(raw), raw));
        }
        return out;
    }

    /** Words per T3 phrase fingerprint, and a cap so one huge page cannot fill the taint store. */
    public static final int PHRASE_WORDS = 3;
    static final int MAX_PHRASES = 20_000;

    /** Fingerprints of every run of {@link #PHRASE_WORDS} words in untrusted output (tier T3 phrase reuse). */
    public static Map<String, Indicator> phrases(String text) {
        Map<String, Indicator> out = new LinkedHashMap<>();
        List<String> words = words(text);
        for (int i = 0; i + PHRASE_WORDS <= words.size() && out.size() < MAX_PHRASES; i++) {
            String raw = String.join(" ", words.subList(i, i + PHRASE_WORDS));
            add(out, new Indicator(Indicator.Type.PHRASE, sha(raw), raw));
        }
        return out;
    }

    /** Lower-cased words (letters and digits), for phrase and content fingerprints. */
    public static List<String> words(String text) {
        List<String> words = new java.util.ArrayList<>();
        if (text == null || text.isEmpty()) return words;
        Matcher m = WORD.matcher(text.length() > 1_000_000 ? text.substring(0, 1_000_000) : text);
        while (m.find()) words.add(m.group().toLowerCase(Locale.ROOT));
        return words;
    }

    /** The fingerprint key a phrase would have; lets a checker look a phrase up without hashing twice. */
    public static String phraseKey(String phrase) {
        return key(Indicator.Type.PHRASE, sha(phrase));
    }

    /**
     * The text as it appears plus what it decodes to: percent-encoding, and any base64 or hex chunks long enough to
     * hide something. An encoded copy of private data is still a copy, and an encoded instruction is still an
     * instruction.
     */
    public static List<String> decodedVariants(String text) {
        List<String> out = new java.util.ArrayList<>();
        if (text == null || text.isEmpty()) return out;
        out.add(text);
        String pct = normalizeText(text);
        if (!pct.equals(text.toLowerCase(Locale.ROOT))) out.add(pct);
        for (String source : List.of(text, pct)) {
            Matcher m = B64_TOKEN.matcher(source);
            while (m.find() && out.size() < 64) {
                String d = decodeBase64(m.group());
                if (d != null) out.add(d);
            }
            m = HEX_TOKEN.matcher(source);
            while (m.find() && out.size() < 64) {
                String d = decodeHex(m.group());
                if (d != null) out.add(d);
            }
        }
        return out;
    }

    static String decodeBase64(String token) {
        String t = token.replace('-', '+').replace('_', '/');
        t = t + "=".repeat((4 - t.length() % 4) % 4);
        try {
            return printable(java.util.Base64.getDecoder().decode(t));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static String decodeHex(String token) {
        if (token.length() % 2 != 0) return null;
        byte[] b = new byte[token.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(token.substring(2 * i, 2 * i + 2), 16);
        return printable(b);
    }

    /** Decoded bytes count only if they look like text, so random identifiers don't decode into noise. */
    private static String printable(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        if (s.isEmpty() || s.indexOf('\uFFFD') >= 0) return null;
        long ok = s.chars().filter(c -> c == '\n' || c == '\t' || c == '\r' || (c >= 0x20 && c != 0x7f)).count();
        long letters = s.chars().filter(Character::isLetter).count();
        return ok == s.length() && letters * 2 >= s.length() ? s : null;
    }

    private static String sha(String s) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(d, 0, 12);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Lower-cases and percent-decodes text so substring matching sees through simple re-encoding. */
    public static String normalizeText(String s) {
        String d = s;
        if (s.indexOf('%') >= 0) {
            try {
                d = URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ignored) {
                d = s;
            }
        }
        return d.toLowerCase(Locale.ROOT);
    }

    static String key(Indicator.Type type, String value) {
        return type.name() + ":" + value;
    }

    private static void add(Map<String, Indicator> out, Indicator i) {
        out.putIfAbsent(key(i.type(), i.value()), i);
    }

    /** owner/repo needs a hyphen, underscore, dot or digit so prose like "and/or" is skipped. */
    static boolean looksLikeRepoId(String owner, String repo) {
        if (owner.length() < 2 || repo.length() < 2) return false;
        String both = owner + repo;
        return both.chars().anyMatch(c -> c == '-' || c == '_' || c == '.' || Character.isDigit(c));
    }

    static String normalizeUrl(String raw) {
        String s = raw.trim();
        int scheme = s.indexOf("://");
        if (scheme < 0) return null;
        s = s.substring(scheme + 3);
        int hash = s.indexOf('#');
        if (hash >= 0) s = s.substring(0, hash);
        int slash = s.indexOf('/');
        String hostPort = slash < 0 ? s : s.substring(0, slash);
        String rest = slash < 0 ? "" : s.substring(slash);
        int at = hostPort.lastIndexOf('@');
        if (at >= 0) hostPort = hostPort.substring(at + 1);
        String host = hostPort;
        int colon = hostPort.lastIndexOf(':');
        if (colon > 0 && hostPort.substring(colon + 1).matches("\\d+")) host = hostPort.substring(0, colon);
        String h = normalizeHost(host);
        if (h == null) return null;
        String path = normalizeText(rest);
        while (path.endsWith("/")) path = path.substring(0, path.length() - 1);
        return h + path;
    }

    static String normalizeHost(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.startsWith("www.")) h = h.substring(4);
        if (h.isEmpty()) return null;
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return h.matches("[a-z0-9.-]+") ? h : null;
    }

    static String normalizePath(String raw) {
        try {
            String p = Path.of(raw.startsWith("~") ? raw.substring(1) : raw).normalize().toString();
            if (p.length() < 3 || p.equals("/")) return null;
            return p.toLowerCase(Locale.ROOT);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String trimPunctuation(String s) {
        int end = s.length();
        while (end > 0 && ".,;:!?'\")]}>".indexOf(s.charAt(end - 1)) >= 0) end--;
        return s.substring(0, end);
    }
}
