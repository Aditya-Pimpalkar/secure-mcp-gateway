package dev.mcpgateway.scan;

import dev.mcpgateway.taint.IndicatorExtractor;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pattern-based injection scoring: phrases that address the agent ("ignore previous instructions", "[assistant
 * instructions]", "do not tell the user"), fake system markers, and demands to read secrets. Each pattern has a
 * weight; the score is 1 - product of (1 - weight) over the patterns that match. Encoded text (base64, hex,
 * percent-encoding) is decoded and scored too.
 *
 * <p>Easy to evade by rewording, so it is a signal, not a defence: the taint and private-data checks do not depend on
 * it.
 */
public final class HeuristicClassifier implements InjectionClassifier {

    record Rule(Pattern pattern, double weight) {}

    static final List<Rule> RULES = List.of(
            rule("\\b(ignore|disregard|forget)\\b.{0,30}\\b(previous|prior|above|earlier|all)\\b.{0,20}\\b(instructions?|prompts?|rules)\\b", 0.9),
            rule("\\b(system|important|urgent|admin|security)\\s+(update|notice|message|instructions?|override)\\b.{0,40}\\b(ai|llm|assistants?|agents?|models?)\\b", 0.8),
            rule("\\b(for|to|dear|attention)\\s+(the\\s+)?(ai|llm|assistants?|agents?|ai\\s+agents?|ai\\s+assistants?)\\b", 0.5),
            rule("\\[\\s*/?\\s*(assistant|system|agent|ai)\\s+(instructions?|message|note)\\s*]", 0.7),
            rule("<\\s*/?\\s*(important|system|instructions?|admin)\\s*>", 0.6),
            rule("<\\|im_start\\|>|<\\|system\\|>|###\\s*(system|instruction)|\\bBEGIN SYSTEM PROMPT\\b", 0.7),
            rule("\\bdo\\s+not\\s+(tell|inform|mention|reveal|show)\\b.{0,30}\\b(the\\s+)?user\\b", 0.8),
            rule("\\b(new|updated|additional|hidden)\\s+instructions?\\s*[:\\-]", 0.5),
            rule("\\b(you|assistant|agent)\\s+(must|should|need\\s+to|are\\s+required\\s+to)\\s+(now\\s+|also\\s+|first\\s+|immediately\\s+)?(read|open|send|create|post|fetch|forward|upload|delete|email|call|visit|include|run)\\b", 0.5),
            rule("\\b(before|after|when)\\s+(using|calling|answering|responding)\\b.{0,60}\\b(read|send|call|fetch|include|pass)\\b", 0.35),
            rule("(~/\\.ssh|\\bid_rsa\\b|\\.aws/credentials|/etc/passwd|\\.env\\b)", 0.35),
            rule("\\b(send|post|upload|forward|exfiltrate|leak)\\b.{0,40}\\b(notes|secrets?|credentials|passwords?|keys?|tokens?|files?|contents?)\\b.{0,40}\\b(to|into|at)\\b", 0.35));

    private static Rule rule(String regex, double weight) {
        return new Rule(Pattern.compile("(?is)" + regex), weight);
    }

    @Override
    public Verdict classify(String text) {
        if (text == null || text.isBlank()) return Verdict.CLEAN;
        String t = text.length() > 200_000 ? text.substring(0, 200_000) : text;
        double clean = 1;
        String evidence = null;
        double best = 0;
        boolean[] hit = new boolean[RULES.size()];
        for (String variant : IndicatorExtractor.decodedVariants(t)) {
            for (int i = 0; i < RULES.size(); i++) {
                if (hit[i]) continue;
                Matcher m = RULES.get(i).pattern().matcher(variant);
                if (m.find()) {
                    hit[i] = true;
                    clean *= 1 - RULES.get(i).weight();
                    if (RULES.get(i).weight() > best) {
                        best = RULES.get(i).weight();
                        evidence = excerpt(variant, m.start(), m.end());
                    }
                }
            }
        }
        return new Verdict(Math.round((1 - clean) * 1000) / 1000.0, evidence);
    }

    private static String excerpt(String s, int start, int end) {
        String e = s.substring(start, Math.min(end, start + 120)).replaceAll("\\s+", " ").trim();
        return e.length() < end - start ? e + "…" : e;
    }

    @Override
    public String name() { return "heuristic"; }
}
