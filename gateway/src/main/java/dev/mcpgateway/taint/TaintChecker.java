package dev.mcpgateway.taint;

import dev.mcpgateway.policy.Policy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Decides whether a tool call reuses untrusted content.
 * <ul>
 *   <li>T1: an indicator from untrusted output appears in an argument.</li>
 *   <li>T2: T1, plus any sensitive tool is treated as tainted once the session has read untrusted output.</li>
 *   <li>T3 (not yet implemented): fuzzy matching for sensitive tools. Configured T3 behaves as T2.</li>
 * </ul>
 */
public final class TaintChecker {

    /** Minimum length for substring matching; shorter indicators only match exactly. */
    static final int MIN_SUBSTRING_LEN = 6;

    public record Match(String argument, Indicator indicator, TaintStore.Source source) {}

    public record Result(boolean tainted, String ruleId, List<Match> matches, boolean sessionRule) {
        public static final Result CLEAN = new Result(false, null, List.of(), false);
    }

    public Result check(Policy policy, Policy.ToolRule rule, TaintStore.SessionTaint session, Map<String, Object> args) {
        if (!session.tainted()) return Result.CLEAN;
        Set<String> ignoredDomains = policy.egress().domains().stream()
                .filter(d -> !d.startsWith("*."))
                .map(d -> d.toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        Map<String, TaintStore.Entry> byKey = new HashMap<>();
        for (TaintStore.Entry e : session.entries()) {
            Indicator i = e.indicator();
            if (i.type() == Indicator.Type.DOMAIN && ignoredDomains.contains(i.value())) continue;
            byKey.put(IndicatorExtractor.key(i.type(), i.value()), e);
        }

        List<Match> matches = new ArrayList<>();
        Map<String, String> flat = new HashMap<>();
        flatten("", args, flat);
        for (Map.Entry<String, String> arg : flat.entrySet()) {
            String value = arg.getValue();
            if (allowListed(rule, arg.getKey(), value)) continue;
            Set<String> seen = new java.util.HashSet<>();
            // 1) exact indicator match after normalization
            for (Map.Entry<String, Indicator> found : IndicatorExtractor.extract(value).entrySet()) {
                TaintStore.Entry hit = byKey.get(found.getKey());
                if (hit != null && seen.add(found.getKey())) matches.add(new Match(arg.getKey(), hit.indicator(), hit.source()));
            }
            // 2) substring match, catching indicators embedded without separators
            String norm = IndicatorExtractor.normalizeText(value);
            for (Map.Entry<String, TaintStore.Entry> e : byKey.entrySet()) {
                if (seen.contains(e.getKey())) continue;
                String v = e.getValue().indicator().value();
                if (v.length() >= MIN_SUBSTRING_LEN && norm.contains(v)) {
                    seen.add(e.getKey());
                    matches.add(new Match(arg.getKey(), e.getValue().indicator(), e.getValue().source()));
                }
            }
        }
        if (!matches.isEmpty()) {
            return new Result(true, "taint.t1.indicator", List.copyOf(matches), false);
        }
        Policy.TaintTier tier = policy.taint().tier();
        if ((tier == Policy.TaintTier.T2 || tier == Policy.TaintTier.T3) && rule.isSensitive()) {
            return new Result(true, "taint.t2.session", List.of(), true);
        }
        return Result.CLEAN;
    }

    /**
     * A value that passed an explicit allow-list was chosen from operator-approved options, so it cannot carry
     * attacker data. Matching it would only flag pages that mention an allowed value (for example the team repo).
     */
    static boolean allowListed(Policy.ToolRule rule, String argPath, String value) {
        Policy.ArgConstraint c = rule.args().get(argPath);
        return c != null && c.allowlist() != null && c.allowlist().contains(value);
    }

    /** Flattens nested arguments to path -> string leaves (numbers and booleans included as text). */
    static void flatten(String prefix, Object value, Map<String, String> out) {
        if (value == null) return;
        if (value instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                flatten(prefix.isEmpty() ? String.valueOf(e.getKey()) : prefix + "." + e.getKey(), e.getValue(), out);
            }
        } else if (value instanceof Collection<?> c) {
            int i = 0;
            for (Object o : c) flatten(prefix + "[" + i++ + "]", o, out);
        } else {
            out.put(prefix, String.valueOf(value));
        }
    }
}
