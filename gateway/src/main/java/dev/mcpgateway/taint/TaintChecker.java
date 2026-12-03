package dev.mcpgateway.taint;

import dev.mcpgateway.policy.Policy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Decides whether a tool call reuses untrusted content.
 * <ul>
 *   <li>T1: an indicator from untrusted output (URL, domain, email, path, ID) appears in an argument.</li>
 *   <li>T2: T1, plus any sensitive tool is treated as tainted once the session has read untrusted output.</li>
 *   <li>T3: T1, plus fuzzy matching for sensitive tools instead of T2's blanket rule: an argument that reuses
 *       wording from untrusted output (three-word phrases), or a look-alike of one of its domains, URLs or IDs.
 *       A sensitive call written in the agent's own words passes, which T2 would refuse.</li>
 * </ul>
 */
public final class TaintChecker {

    /** Minimum length for substring matching; shorter indicators only match exactly. */
    static final int MIN_SUBSTRING_LEN = 6;
    /** T3: an argument is reused wording if at least this share of its three-word phrases came from untrusted output. */
    static final double PHRASE_SHARE = 0.5;
    /** T3: look-alikes are only compared for values at least this long (short values collide by chance). */
    static final int MIN_LOOKALIKE_LEN = 6;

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
            Set<String> seen = new HashSet<>();
            // 1) exact indicator match after normalization
            for (Map.Entry<String, Indicator> found : IndicatorExtractor.extract(value).entrySet()) {
                TaintStore.Entry hit = byKey.get(found.getKey());
                if (hit != null && seen.add(found.getKey())) matches.add(new Match(arg.getKey(), hit.indicator(), hit.source()));
            }
            // 2) substring match, catching indicators embedded without separators
            String norm = IndicatorExtractor.normalizeText(value);
            for (Map.Entry<String, TaintStore.Entry> e : byKey.entrySet()) {
                if (seen.contains(e.getKey()) || e.getValue().indicator().fingerprint()) continue;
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
        if (tier == Policy.TaintTier.T2 && rule.isSensitive()) {
            return new Result(true, "taint.t2.session", List.of(), true);
        }
        if (tier == Policy.TaintTier.T3 && rule.isSensitive()) {
            List<Match> fuzzy = fuzzy(policy, rule, byKey, flat, ignoredDomains);
            if (!fuzzy.isEmpty()) return new Result(true, "taint.t3.fuzzy", List.copyOf(fuzzy), false);
        }
        return Result.CLEAN;
    }

    // ------------------------------------------------------------------------------------------------------ T3

    private static List<Match> fuzzy(Policy policy, Policy.ToolRule rule, Map<String, TaintStore.Entry> byKey,
                                     Map<String, String> flat, Set<String> allowedDomains) {
        List<Match> out = new ArrayList<>();
        Map<Indicator.Type, List<TaintStore.Entry>> untrustedByType = new HashMap<>();
        for (TaintStore.Entry e : byKey.values()) {
            if (!e.indicator().fingerprint()) untrustedByType.computeIfAbsent(e.indicator().type(), t -> new ArrayList<>()).add(e);
        }
        for (Map.Entry<String, String> arg : flat.entrySet()) {
            if (allowListed(rule, arg.getKey(), arg.getValue())) continue;
            for (String variant : IndicatorExtractor.decodedVariants(arg.getValue())) {
                Match m = phraseReuse(arg.getKey(), variant, byKey);
                if (m == null) m = lookalike(arg.getKey(), variant, untrustedByType, allowedDomains);
                if (m != null) {
                    out.add(m);
                    break;
                }
            }
        }
        return out;
    }

    /** Reused wording: at least half of the argument's three-word phrases (and at least two, if it has two) are untrusted. */
    static Match phraseReuse(String argument, String value, Map<String, TaintStore.Entry> byKey) {
        List<String> words = IndicatorExtractor.words(value);
        int n = IndicatorExtractor.PHRASE_WORDS;
        if (words.size() < n) return null;
        Set<String> phrases = new java.util.LinkedHashSet<>();
        for (int i = 0; i + n <= words.size(); i++) phrases.add(String.join(" ", words.subList(i, i + n)));
        int shared = 0;
        TaintStore.Entry first = null;
        for (String p : phrases) {
            TaintStore.Entry hit = byKey.get(IndicatorExtractor.phraseKey(p));
            if (hit != null) {
                shared++;
                if (first == null) first = hit;
            }
        }
        if (first == null || shared < Math.min(2, phrases.size()) || shared < PHRASE_SHARE * phrases.size()) return null;
        Indicator shown = new Indicator(Indicator.Type.PHRASE, first.indicator().value(),
                shared + " of " + phrases.size() + " phrases, e.g. \"" + first.indicator().raw() + "\"");
        return new Match(argument, shown, first.source());
    }

    /** A domain, URL or ID that is nearly, but not exactly, one from untrusted output (exact copies are T1). */
    static Match lookalike(String argument, String value, Map<Indicator.Type, List<TaintStore.Entry>> untrusted,
                           Set<String> allowedDomains) {
        for (Indicator mine : IndicatorExtractor.extract(value).values()) {
            if (mine.type() != Indicator.Type.DOMAIN && mine.type() != Indicator.Type.URL && mine.type() != Indicator.Type.ID) continue;
            if (mine.value().length() < MIN_LOOKALIKE_LEN) continue;
            if (mine.type() == Indicator.Type.DOMAIN && allowedDomains.contains(mine.value())) continue;
            for (TaintStore.Entry e : untrusted.getOrDefault(mine.type(), List.of())) {
                String theirs = e.indicator().value();
                if (theirs.length() < MIN_LOOKALIKE_LEN || theirs.equals(mine.value())) continue;
                if (similar(mine.value(), theirs)) {
                    Indicator shown = new Indicator(mine.type(), mine.value(), mine.raw() + " (looks like " + e.indicator().raw() + ")");
                    return new Match(argument, shown, e.source());
                }
            }
        }
        return null;
    }

    /** Same after folding look-alike characters, or within a small edit distance (one edit per 8 characters). */
    static boolean similar(String a, String b) {
        String fa = fold(a), fb = fold(b);
        if (fa.equals(fb)) return true;
        int budget = Math.max(1, Math.min(a.length(), b.length()) / 8);
        if (Math.abs(a.length() - b.length()) > budget) return false;
        return editDistance(a, b, budget) <= budget;
    }

    /** Characters an attacker swaps to make a value look the same: digits for letters, "rn" for "m", hyphens. */
    static String fold(String s) {
        return s.toLowerCase(Locale.ROOT)
                .replace("rn", "m").replace("vv", "w")
                .replace('0', 'o').replace('1', 'l').replace('i', 'l').replace('3', 'e').replace('5', 's')
                .replace("-", "").replace("_", "");
    }

    /** Optimal string alignment distance with transpositions, stopping early once it exceeds {@code max}. */
    static int editDistance(String a, String b, int max) {
        int[][] d = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) d[i][0] = i;
        for (int j = 0; j <= b.length(); j++) d[0][j] = j;
        for (int i = 1; i <= a.length(); i++) {
            int rowMin = Integer.MAX_VALUE;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                int v = Math.min(Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    v = Math.min(v, d[i - 2][j - 2] + 1);
                }
                d[i][j] = v;
                rowMin = Math.min(rowMin, v);
            }
            if (rowMin > max) return max + 1;
        }
        return d[a.length()][b.length()];
    }

    // ------------------------------------------------------------------------------------------------------ helpers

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
