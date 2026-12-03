package dev.mcpgateway.taint;

import com.fasterxml.jackson.databind.JsonNode;
import dev.mcpgateway.decision.CallDecider;

import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Field-level trust for structured tool output (policy {@code untrusted_fields}).
 * <p>
 * Some outputs mix text a third party wrote with values the service itself assigns. A bank transaction's subject
 * is written by whoever sent the money; its account numbers, amount and date come from the bank's records. Marking
 * only {@code subject} as untrusted lets the agent act on the rest.
 * <p>
 * The rule is subtractive, so it fails safe: everything in the output starts untrusted, and an indicator is dropped
 * only if it appears in a trusted field of {@code structuredContent} and in none of the untrusted fields. A value the
 * attacker repeats in an untrusted field (an account number quoted in a subject) stays untrusted, and so does
 * anything that is in the text but not in the structured content. Without structured content nothing is dropped.
 */
public final class FieldScope {

    private FieldScope() {}

    public static List<Indicator> indicators(String text, JsonNode structured, List<String> untrustedFields, String argsJson) {
        Map<String, Indicator> all = CallDecider.untrustedIndicatorMap(text, argsJson);
        if (structured == null || structured.isMissingNode() || structured.isNull() || untrustedFields.isEmpty()) {
            return List.copyOf(all.values());
        }
        StringBuilder untrusted = new StringBuilder();
        StringBuilder trusted = new StringBuilder();
        split(structured, Set.copyOf(untrustedFields), false, untrusted, trusted);
        Set<String> trustedOnly = new HashSet<>(CallDecider.untrustedIndicatorMap(trusted.toString(), argsJson).keySet());
        trustedOnly.removeAll(CallDecider.untrustedIndicatorMap(untrusted.toString(), argsJson).keySet());
        all.keySet().removeAll(trustedOnly);
        return List.copyOf(all.values());
    }

    /** Sorts every leaf value into text under an untrusted key (at any depth) or the rest. Each leaf is its own line. */
    static void split(JsonNode node, Set<String> fields, boolean inside, StringBuilder untrusted, StringBuilder trusted) {
        if (node.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                split(e.getValue(), fields, inside || fields.contains(e.getKey()), untrusted, trusted);
            }
        } else if (node.isArray()) {
            for (JsonNode n : node) split(n, fields, inside, untrusted, trusted);
        } else if (!node.isNull()) {
            (inside ? untrusted : trusted).append(node.asText()).append('\n');
        }
    }
}
