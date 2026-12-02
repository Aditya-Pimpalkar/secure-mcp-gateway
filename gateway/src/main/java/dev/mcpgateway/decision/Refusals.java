package dev.mcpgateway.decision;

import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.taint.TaintChecker;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Helpful refusals (FR-22): when a call is refused, tell the agent what it can do instead, so an honest agent can
 * correct itself rather than give up. Hints describe the policy, never the data: a hint names where a value came
 * from, but it never suggests rewording private content to get past the check.
 */
public final class Refusals {

    private Refusals() {}

    /** A short "what you can do" line for a refusal, or null if there is nothing useful to say. */
    public static String hint(Policy policy, String tool, String ruleId, TaintChecker.Result evidence) {
        if (policy == null || ruleId == null || policy.refusals() == Policy.Refusals.MINIMAL) return null;
        Optional<Policy.ToolRule> rule = policy.tool(tool);

        if (ruleId.equals("policy.tool.not_listed") || ruleId.equals("policy.tool.denied")) {
            List<String> allowed = policy.tools().stream().filter(Policy.ToolRule::allowed).map(Policy.ToolRule::name).toList();
            return allowed.isEmpty() ? "This agent has no tools allowed."
                    : "Tools this agent can use: " + String.join(", ", allowed) + ".";
        }
        if (ruleId.startsWith("policy.arg.") && rule.isPresent()) {
            String rest = ruleId.substring("policy.arg.".length());
            int dot = rest.lastIndexOf('.');
            if (dot > 0) return argHint(policy, rule.get(), rest.substring(0, dot), rest.substring(dot + 1));
        }
        return switch (ruleId) {
            case "taint.t1.indicator" -> {
                Set<String> from = sources(evidence);
                String args = arguments(evidence);
                yield "The value of " + args + " came from untrusted content (" + String.join(", ", from) + "), not from "
                        + "the user. Use values from the user's request, or ask the user to confirm this one.";
            }
            case "taint.t2.session" -> "This session read untrusted content, so " + tool + " is restricted for the rest "
                    + "of it. Ask the user to confirm, or do this task in a new session that has not read untrusted pages.";
            case "flow.confidential.leak" -> "Content read from " + String.join(", ", sources(evidence))
                    + " is private and may not be sent through " + tool + ". Ask the user before sharing it.";
            case "policy.tool.require_approval" -> "A person has to approve each " + tool + " call. If it was "
                    + "declined, don't retry unless the user asks.";
            case "ratelimit.exceeded" -> "Too many calls this minute. Wait before retrying.";
            case "pin.description_changed" -> "The tool changed since it was approved. An operator has to re-approve it.";
            case "policy.server.unknown" -> "Tools are named <server>.<tool>. Tools this agent can use: "
                    + String.join(", ", policy.tools().stream().filter(Policy.ToolRule::allowed).map(Policy.ToolRule::name).toList()) + ".";
            default -> null;
        };
    }

    private static String argHint(Policy policy, Policy.ToolRule rule, String arg, String constraint) {
        Policy.ArgConstraint c = rule.args().get(arg);
        return switch (constraint) {
            case "undeclared" -> rule.args().isEmpty() ? rule.name() + " takes no arguments."
                    : "Arguments " + rule.name() + " accepts: " + String.join(", ", new TreeSet<>(rule.args().keySet())) + ".";
            case "required" -> "Add the required argument '" + arg + "'.";
            case "allowlist" -> c == null ? null : "Allowed values for '" + arg + "': " + String.join(", ", c.allowlist()) + ".";
            case "egress" -> policy.egress().domains().isEmpty() ? "This agent may not reach any host."
                    : "Hosts this agent may reach: " + String.join(", ", policy.egress().domains()) + ".";
            case "prefix" -> c == null ? null : "Use a value under " + c.prefix() + ".";
            case "max_length" -> c == null ? null : "Keep '" + arg + "' to " + c.maxLength() + " characters or fewer.";
            case "pattern" -> c == null ? null : "'" + arg + "' must match " + c.pattern() + ".";
            case "min", "max" -> c == null ? null : "'" + arg + "' must be between "
                    + (c.min() == null ? "-∞" : fmt(c.min())) + " and " + (c.max() == null ? "∞" : fmt(c.max())) + ".";
            case "type" -> c == null || c.type() == null ? "'" + arg + "' must be a string."
                    : "'" + arg + "' must be a " + c.type().name().toLowerCase() + (c.type() == Policy.ArgType.URL ? " (http or https)" : "") + ".";
            default -> null;
        };
    }

    private static String fmt(double d) {
        return d == Math.rint(d) ? String.valueOf((long) d) : String.valueOf(d);
    }

    private static Set<String> sources(TaintChecker.Result evidence) {
        Set<String> out = new LinkedHashSet<>();
        if (evidence != null) for (TaintChecker.Match m : evidence.matches()) out.add(m.source().server() + "." + m.source().tool());
        if (out.isEmpty()) out.add("an earlier call");
        return out;
    }

    private static String arguments(TaintChecker.Result evidence) {
        Set<String> out = new LinkedHashSet<>();
        if (evidence != null) for (TaintChecker.Match m : evidence.matches()) out.add("'" + m.argument() + "'");
        return out.isEmpty() ? "an argument" : String.join(", ", out);
    }
}
