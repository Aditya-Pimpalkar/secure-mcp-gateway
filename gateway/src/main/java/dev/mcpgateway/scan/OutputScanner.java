package dev.mcpgateway.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.taint.Indicator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Scans a tool's output before the agent sees it (FR-16): secrets in any output, and prompt injection in untrusted
 * output. The policy's {@code outputs} block says whether to flag, redact or withhold.
 */
public final class OutputScanner {

    /**
     * One thing found in an output. ruleId is output.secret, output.injection or output.classifier_unavailable.
     * reason is for the audit log (it may quote the output); agentReason is what a withheld notice tells the agent,
     * and never repeats the withheld text.
     */
    public record Finding(String ruleId, Policy.OnOutput action, String reason, String agentReason) {}

    /**
     * response: what to send to the agent (the original, a redacted copy, or a withheld notice).
     * secretIndicators: secrets the agent will see, to be remembered as private data.
     */
    public record Result(JsonNode response, List<Finding> findings, boolean withheld, List<Indicator> secretIndicators) {
        public boolean clean() { return findings.isEmpty(); }
    }

    private final InjectionClassifier classifier;
    private final double cutoff;
    private final boolean failClosed;
    private final ObjectMapper json;

    /** classifier may be null (no injection scoring). */
    public OutputScanner(InjectionClassifier classifier, double cutoff, boolean failClosed, ObjectMapper json) {
        this.classifier = classifier;
        this.cutoff = cutoff;
        this.failClosed = failClosed;
        this.json = json;
    }

    public static OutputScanner heuristic(ObjectMapper json) {
        return new OutputScanner(new HeuristicClassifier(), 0.5, false, json);
    }

    public InjectionClassifier classifier() { return classifier; }

    public Result scan(Policy policy, boolean untrusted, JsonNode resp, String text) {
        List<Finding> findings = new ArrayList<>();
        boolean withhold = false;
        boolean redact = false;
        List<Indicator> secrets = List.of();

        Policy.OnOutput onSecret = policy.outputs().secrets();
        if (onSecret != Policy.OnOutput.OFF) {
            List<String> kinds = Secrets.kinds(text);
            if (!kinds.isEmpty()) {
                String what = "output contains " + String.join(", ", kinds);
                findings.add(new Finding("output.secret", onSecret, what, what));
                switch (onSecret) {
                    case BLOCK -> withhold = true;
                    case REDACT -> redact = true;
                    default -> secrets = List.copyOf(Secrets.indicators(text).values());
                }
            }
        }

        Policy.OnOutput onInjection = policy.outputs().injection();
        if (untrusted && classifier != null && onInjection != Policy.OnOutput.OFF) {
            try {
                InjectionClassifier.Verdict v = classifier.classify(text);
                if (v.score() >= cutoff) {
                    Policy.OnOutput action = onInjection == Policy.OnOutput.REDACT ? Policy.OnOutput.BLOCK : onInjection;
                    findings.add(new Finding("output.injection", action, "untrusted output scored " + v.score() + " by the "
                            + classifier.name() + " injection classifier" + (v.evidence() == null ? "" : ": \"" + v.evidence() + "\""),
                            "untrusted output looked like instructions to the agent (score " + v.score() + ")"));
                    if (action == Policy.OnOutput.BLOCK) withhold = true;
                }
            } catch (IOException | RuntimeException e) {
                Policy.OnOutput action = failClosed ? Policy.OnOutput.BLOCK : Policy.OnOutput.FLAG;
                findings.add(new Finding("output.classifier_unavailable", action,
                        "injection classifier unavailable (" + e.getMessage() + ")" + (failClosed ? "; failing closed" : "; output not scored"),
                        "the injection classifier is unavailable"));
                if (failClosed) withhold = true;
            }
        }

        if (withhold) {
            Finding why = findings.stream().filter(f -> f.action() == Policy.OnOutput.BLOCK).findFirst().orElse(findings.getFirst());
            return new Result(withheld(resp, why), List.copyOf(findings), true, List.of());
        }
        return new Result(redact ? redacted(resp) : resp, List.copyOf(findings), false, secrets);
    }

    private JsonNode withheld(JsonNode resp, Finding why) {
        ObjectNode out = resp.deepCopy();
        ObjectNode result = json.createObjectNode();
        result.putArray("content").addObject().put("type", "text")
                .put("text", "Output withheld by Secure MCP Gateway (rule " + why.ruleId() + "): " + why.agentReason()
                        + ". Ask the user how to proceed; don't retry the same call.");
        result.put("isError", true);
        out.remove("error");
        out.set("result", result);
        return out;
    }

    private JsonNode redacted(JsonNode resp) {
        JsonNode copy = resp.deepCopy();
        redactText(copy);
        return copy;
    }

    /** Redacts every string in the result (text content, embedded resources, structured content). */
    private static void redactText(JsonNode node) {
        if (node instanceof ObjectNode o) {
            List<String> names = new ArrayList<>();
            o.fieldNames().forEachRemaining(names::add);
            for (String name : names) {
                JsonNode v = o.get(name);
                if (v.isTextual()) o.put(name, Secrets.redact(v.asText()));
                else redactText(v);
            }
        } else if (node != null && node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                JsonNode v = node.get(i);
                if (v.isTextual()) ((com.fasterxml.jackson.databind.node.ArrayNode) node).set(i, Secrets.redact(v.asText()));
                else redactText(v);
            }
        }
    }
}
