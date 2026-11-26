package dev.mcpgateway.taint;

import java.net.IDN;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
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
