package dev.mcpgateway.scan;

import java.io.IOException;

/**
 * Scores text for prompt injection: instructions aimed at the agent rather than content for the user (FR-16).
 * The built-in {@link HeuristicClassifier} is pattern-based; {@link HttpClassifier} calls an external model.
 */
public interface InjectionClassifier {

    /** score is 0 (content) to 1 (an instruction to the agent); evidence is a short excerpt that drove it. */
    record Verdict(double score, String evidence) {
        public static final Verdict CLEAN = new Verdict(0, null);
    }

    Verdict classify(String text) throws IOException;

    /** Name shown in the audit log, for example "heuristic" or "http". */
    String name();
}
