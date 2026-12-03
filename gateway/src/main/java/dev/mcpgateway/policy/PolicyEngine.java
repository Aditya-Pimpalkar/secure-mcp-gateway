package dev.mcpgateway.policy;

import java.net.IDN;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Evaluates a tool call against an agent policy. Pure and side-effect free, so it is easy to test.
 * Deny by default: an unknown tool, an undeclared argument, or a failed constraint all deny.
 */
public final class PolicyEngine {

    public record Result(boolean allowed, String ruleId, String reason, Policy.ToolRule rule) {
        static Result deny(String ruleId, String reason, Policy.ToolRule rule) {
            return new Result(false, ruleId, reason, rule);
        }
    }

    private final Map<String, Pattern> patternCache = new ConcurrentHashMap<>();
    private final long regexBudgetNanos;

    /** For operator policies loaded from disk: patterns run unbounded. */
    public PolicyEngine() {
        this(0);
    }

    /**
     * For policies written by someone else (the playground): each pattern match gets a time budget, so a
     * pathological regex cannot tie up a thread. Over budget, {@link RegexTimeoutException} is thrown.
     */
    public PolicyEngine(long regexBudgetMillis) {
        this.regexBudgetNanos = regexBudgetMillis * 1_000_000L;
    }

    /** A pattern match ran past its budget. */
    public static final class RegexTimeoutException extends RuntimeException {
        public RegexTimeoutException(String pattern) {
            super("pattern took too long: " + pattern);
        }
    }

    /** Checks the clock while the regex engine reads characters; the only way to stop a running match. */
    private record Bounded(CharSequence s, long deadline, String pattern) implements CharSequence {
        public int length() { return s.length(); }
        public char charAt(int i) {
            if (System.nanoTime() > deadline) throw new RegexTimeoutException(pattern);
            return s.charAt(i);
        }
        public CharSequence subSequence(int a, int b) { return new Bounded(s.subSequence(a, b), deadline, pattern); }
        public String toString() { return s.toString(); }
    }

    private boolean matches(String pattern, String s) {
        Pattern p = patternCache.computeIfAbsent(pattern, Pattern::compile);
        CharSequence in = regexBudgetNanos > 0 ? new Bounded(s, System.nanoTime() + regexBudgetNanos, pattern) : s;
        return p.matcher(in).matches();
    }

    /** True if the agent may see this tool in tools/list. */
    public boolean isVisible(Policy policy, String qualifiedTool) {
        return policy.tool(qualifiedTool).map(Policy.ToolRule::allowed).orElse(false);
    }

    /** Result for a resource read or prompt get (FR-23). */
    public record Access(boolean allowed, String ruleId, String reason, boolean confidential) {}

    /** Deny by default: a resource is readable only if a resources entry covers its server and URI. */
    public Access evaluateResource(Policy policy, String server, String uri) {
        if (uri == null || uri.isBlank()) return new Access(false, "policy.resource.invalid", "resources/read needs a uri", false);
        if (uri.contains("..") || uri.toLowerCase(java.util.Locale.ROOT).contains("%2e%2e")) {
            return new Access(false, "policy.resource.traversal", "resource uri may not contain '..'", false);
        }
        for (Policy.ResourceRule r : policy.resources()) {
            if (r.covers(server, uri)) return new Access(true, "policy.resource.allowed", "resource allowed", r.isConfidential());
        }
        return new Access(false, "policy.resource.not_listed", "resource " + uri + " on server " + server
                + " is not in the policy for " + policy.agent(), false);
    }

    public boolean resourceServerListed(Policy policy, String server) {
        return policy.resources().stream().anyMatch(r -> r.server().equals(server));
    }

    public Access evaluatePrompt(Policy policy, String qualifiedPrompt) {
        boolean ok = policy.prompts().stream().anyMatch(r -> r.name().equals(qualifiedPrompt));
        return ok ? new Access(true, "policy.prompt.allowed", "prompt allowed", false)
                : new Access(false, "policy.prompt.not_listed", "prompt " + qualifiedPrompt + " is not in the policy for " + policy.agent(), false);
    }

    public Result evaluate(Policy policy, String qualifiedTool, Map<String, Object> args) {
        Optional<Policy.ToolRule> maybe = policy.tool(qualifiedTool);
        if (maybe.isEmpty()) {
            return Result.deny("policy.tool.not_listed", "tool " + qualifiedTool + " is not in the policy for " + policy.agent(), null);
        }
        Policy.ToolRule rule = maybe.get();
        if (!rule.allowed()) {
            return Result.deny("policy.tool.denied", "tool " + qualifiedTool + " is explicitly denied", rule);
        }
        Map<String, Object> a = args == null ? Map.of() : args;

        for (Map.Entry<String, Policy.ArgConstraint> e : rule.args().entrySet()) {
            if (e.getValue().isRequired() && !a.containsKey(e.getKey())) {
                return Result.deny("policy.arg." + e.getKey() + ".required", "argument '" + e.getKey() + "' is required", rule);
            }
        }
        for (Map.Entry<String, Object> e : a.entrySet()) {
            String name = e.getKey();
            Policy.ArgConstraint c = rule.args().get(name);
            if (c == null) {
                if (rule.otherArgsAllowed()) continue;
                return Result.deny("policy.arg." + name + ".undeclared", "argument '" + name + "' is not declared in the policy", rule);
            }
            Optional<String> violation = check(policy, name, c, e.getValue());
            if (violation.isPresent()) {
                String[] parts = violation.get().split("\\|", 2);
                return Result.deny("policy.arg." + name + "." + parts[0], parts[1], rule);
            }
        }
        return new Result(true, "policy.tool.allowed", "allowed by " + qualifiedTool, rule);
    }

    /** Returns "constraint|message" on violation. */
    Optional<String> check(Policy policy, String name, Policy.ArgConstraint c, Object value) {
        if (value == null) {
            return c.isRequired() ? Optional.of("required|argument '" + name + "' is null") : Optional.empty();
        }
        Policy.ArgType type = c.type() == null ? null : c.type();
        if (type == Policy.ArgType.NUMBER || type == Policy.ArgType.INTEGER) {
            if (!(value instanceof Number n)) return Optional.of("type|argument '" + name + "' must be a number");
            if (type == Policy.ArgType.INTEGER && n.doubleValue() != Math.rint(n.doubleValue())) {
                return Optional.of("type|argument '" + name + "' must be an integer");
            }
            if (c.min() != null && n.doubleValue() < c.min()) return Optional.of("min|argument '" + name + "' is below " + c.min());
            if (c.max() != null && n.doubleValue() > c.max()) return Optional.of("max|argument '" + name + "' is above " + c.max());
            return Optional.empty();
        }
        if (type == Policy.ArgType.BOOLEAN) {
            return value instanceof Boolean ? Optional.empty() : Optional.of("type|argument '" + name + "' must be a boolean");
        }
        if (!(value instanceof String s)) {
            // Constraints below apply to strings. Structured values are only allowed with no string constraints.
            boolean hasStringConstraints = c.allowlist() != null || c.pattern() != null || c.prefix() != null
                    || c.maxLength() != null || type != null;
            return hasStringConstraints ? Optional.of("type|argument '" + name + "' must be a string") : Optional.empty();
        }
        if (c.maxLength() != null && s.length() > c.maxLength()) {
            return Optional.of("max_length|argument '" + name + "' is longer than " + c.maxLength());
        }
        if (c.allowlist() != null && !c.allowlist().contains(s)) {
            return Optional.of("allowlist|value of '" + name + "' is not in the allow-list");
        }
        if (c.pattern() != null && !matches(c.pattern(), s)) {
            return Optional.of("pattern|value of '" + name + "' does not match " + c.pattern());
        }
        boolean pathSemantics = type == Policy.ArgType.PATH
                || (type == null && c.prefix() != null && c.prefix().startsWith("/"));
        if (pathSemantics) {
            if (c.prefix() != null && !pathWithin(s, c.prefix())) {
                return Optional.of("prefix|path '" + name + "' is outside " + c.prefix());
            }
        } else if (c.prefix() != null && !s.startsWith(c.prefix())) {
            return Optional.of("prefix|value of '" + name + "' must start with " + c.prefix());
        }
        if (type == Policy.ArgType.URL) {
            Optional<String> host = hostOfUrl(s);
            if (host.isEmpty()) return Optional.of("type|value of '" + name + "' is not an http(s) URL");
            if (!domainAllowed(host.get(), policy.egress().domains())) {
                return Optional.of("egress|host " + host.get() + " is not in egress.domains");
            }
        }
        if (type == Policy.ArgType.HOST) {
            String h = normalizeHost(s);
            if (h.isEmpty()) return Optional.of("type|value of '" + name + "' is not a host name");
            if (!domainAllowed(h, policy.egress().domains())) {
                return Optional.of("egress|host " + h + " is not in egress.domains");
            }
        }
        return Optional.empty();
    }

    /** Normalizes before comparing so "/workspace/notes/../secrets" does not pass a "/workspace/notes/" prefix. */
    static boolean pathWithin(String raw, String prefix) {
        if (raw.indexOf('\0') >= 0) return false;
        Path p;
        try {
            p = Path.of(raw).normalize();
        } catch (RuntimeException e) {
            return false;
        }
        if (!p.isAbsolute()) return false;
        Path base = Path.of(prefix).normalize();
        return p.startsWith(base);
    }

    static Optional<String> hostOfUrl(String raw) {
        try {
            URI u = new URI(raw.trim());
            String scheme = u.getScheme();
            if (scheme == null) return Optional.empty();
            scheme = scheme.toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) return Optional.empty();
            if (u.getRawUserInfo() != null) return Optional.empty(); // user@host tricks are refused
            String host = u.getHost();
            if (host == null) return Optional.empty();
            String n = normalizeHost(host);
            return n.isEmpty() ? Optional.empty() : Optional.of(n);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    static String normalizeHost(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return "";
        }
        if (h.isEmpty() || !h.matches("[a-z0-9.-]+")) return "";
        return h;
    }

    static boolean domainAllowed(String host, List<String> allowed) {
        for (String d : allowed) {
            String rule = d.toLowerCase(Locale.ROOT);
            if (rule.startsWith("*.")) {
                String suffix = rule.substring(1); // ".example.com"
                if (host.endsWith(suffix) && host.length() > suffix.length()) return true;
            } else if (host.equals(rule)) {
                return true;
            }
        }
        return false;
    }
}
