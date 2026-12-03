package dev.mcpgateway.scan;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * First-sight scanning of tool descriptions (FR-26). A malicious server can hide instructions in a tool's description
 * or in its argument descriptions ("tool poisoning"); the agent reads them as part of its prompt. This scores all of
 * that text with the pattern classifier. Pattern-based, so a careful attacker can reword around it; pinning (FR-12)
 * is what stops a description from changing after it was approved.
 */
public final class DescriptionScanner {

    private final InjectionClassifier classifier;
    private final double cutoff;

    public DescriptionScanner(InjectionClassifier classifier, double cutoff) {
        this.classifier = classifier;
        this.cutoff = cutoff;
    }

    public static DescriptionScanner heuristic() {
        return new DescriptionScanner(new HeuristicClassifier(), 0.5);
    }

    /** A reason to quarantine the tool, or null if its descriptions look like documentation. */
    public String scan(JsonNode tool) {
        List<String> texts = new ArrayList<>();
        texts.add(tool.path("title").asText(""));
        texts.add(tool.path("description").asText(""));
        collect(tool.path("inputSchema"), texts);
        String all = String.join("\n", texts);
        try {
            InjectionClassifier.Verdict v = classifier.classify(all);
            if (v.score() < cutoff) return null;
            return "description reads like instructions to the agent (score " + v.score()
                    + (v.evidence() == null ? "" : ": \"" + v.evidence() + "\"") + ")";
        } catch (Exception e) {
            return "description could not be scanned (" + e.getMessage() + ")";
        }
    }

    /** Every "description" and "title" string inside a JSON Schema, at any depth. */
    static void collect(JsonNode node, List<String> out) {
        if (node == null) return;
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> e : node.properties()) {
                if ((e.getKey().equals("description") || e.getKey().equals("title")) && e.getValue().isTextual()) {
                    out.add(e.getValue().asText());
                } else {
                    collect(e.getValue(), out);
                }
            }
        } else if (node.isArray()) {
            node.forEach(n -> collect(n, out));
        }
    }
}
