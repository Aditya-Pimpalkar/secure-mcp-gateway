package dev.mcpgateway.taint;

import dev.mcpgateway.policy.Policy;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The confidentiality half of taint tracking: content that came from a private source may not leave through a
 * sink (a tool that sends data out, such as a URL fetch or a public issue). The integrity half
 * ({@link TaintChecker}) asks "did an untrusted page steer this call?"; this one asks "would this call carry private
 * data out?". Together they cover the "lethal trifecta" of private data, untrusted content and a way out.
 *
 * <p>Each argument is checked as written and in decoded forms (percent-encoding, base64, hex), against indicators
 * (paths, IDs, hosts, ticket keys such as ACME-4471, ...) and six-word content fingerprints of what the private source returned.
 */
public final class ConfidentialityChecker {

    /** Evidence kept per decision: enough to show why, without copying the whole private text into the audit log. */
    static final int MAX_CONTENT_MATCHES_PER_ARG = 3;
    static final int MAX_MATCHES = 10;

    public record Result(boolean leak, List<TaintChecker.Match> matches) {
        public static final Result NONE = new Result(false, List.of());
    }

    public Result check(Policy.ToolRule rule, TaintStore.SessionTaint privateData, Map<String, Object> args) {
        if (!rule.isSink() || !privateData.tainted() || privateData.entries().isEmpty()) return Result.NONE;
        Map<String, TaintStore.Entry> byKey = new HashMap<>();
        for (TaintStore.Entry e : privateData.entries()) {
            byKey.put(IndicatorExtractor.key(e.indicator().type(), e.indicator().value()), e);
        }
        Map<String, String> flat = new HashMap<>();
        TaintChecker.flatten("", args, flat);
        List<TaintChecker.Match> matches = new ArrayList<>();
        for (Map.Entry<String, String> arg : flat.entrySet()) {
            if (TaintChecker.allowListed(rule, arg.getKey(), arg.getValue())) continue;
            Set<String> seen = new HashSet<>();
            int content = 0;
            for (String variant : IndicatorExtractor.decodedVariants(arg.getValue())) {
                Map<String, Indicator> found = new HashMap<>(IndicatorExtractor.extract(variant));
                found.putAll(IndicatorExtractor.ticketKeys(variant));
                found.putAll(IndicatorExtractor.shingles(variant));
                found.putAll(dev.mcpgateway.scan.Secrets.indicators(variant));
                for (String k : found.keySet()) {
                    TaintStore.Entry hit = byKey.get(k);
                    if (hit == null || !seen.add(k) || matches.size() >= MAX_MATCHES) continue;
                    boolean isContent = hit.indicator().type() == Indicator.Type.CONTENT;
                    if (isContent && content >= MAX_CONTENT_MATCHES_PER_ARG) continue;
                    if (isContent) content++;
                    matches.add(new TaintChecker.Match(arg.getKey(), hit.indicator(), hit.source()));
                }
            }
        }
        return matches.isEmpty() ? Result.NONE : new Result(true, List.copyOf(matches));
    }

    /** Indicators plus content fingerprints of a private tool output, minus anything the agent itself supplied. */
    public static List<Indicator> privateIndicators(String output, Set<String> ownKeys) {
        Map<String, Indicator> all = new HashMap<>(IndicatorExtractor.extract(output));
        IndicatorExtractor.ticketKeys(output).forEach(all::putIfAbsent);
        all.putAll(IndicatorExtractor.shingles(output));
        all.putAll(dev.mcpgateway.scan.Secrets.indicators(output));
        return all.entrySet().stream().filter(e -> !ownKeys.contains(e.getKey())).map(Map.Entry::getValue).toList();
    }
}
