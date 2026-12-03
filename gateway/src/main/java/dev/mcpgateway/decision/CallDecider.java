package dev.mcpgateway.decision;

import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.taint.ConfidentialityChecker;
import dev.mcpgateway.taint.Indicator;
import dev.mcpgateway.taint.IndicatorExtractor;
import dev.mcpgateway.taint.TaintChecker;
import dev.mcpgateway.taint.TaintStore;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The tool-call decision, without any I/O: policy, then private data, then untrusted content, then always-approve.
 * The live gateway, the policy playground and {@code policy test} all run this same code, so a simulated decision is
 * the decision the gateway would make.
 *
 * <p>Approvals are the one step that needs the outside world; callers pass an {@link Approver} (the live gateway
 * holds the call for a person, a simulation answers at once).
 */
public final class CallDecider {

    public enum Action { BLOCK, REQUIRE_APPROVAL, FLAG }

    /** One check that fired. {@code evidence} and {@code session} explain it (which value, from where). */
    public record Check(Action action, String ruleId, String reason, TaintChecker.Result evidence, TaintStore.SessionTaint session) {}

    public enum Status {
        ALLOWED, FLAGGED, APPROVED, BLOCKED, REJECTED;

        public boolean proceeds() { return this == ALLOWED || this == FLAGGED || this == APPROVED; }
    }

    /** What happened to the call. {@code evidence} is the last check with evidence, for the audit log. */
    public record Outcome(Status status, String ruleId, String reason, String hint, String approvedBy,
                          Check evidence, Policy.ToolRule rule) {}

    public record ApprovalResult(boolean approved, String by, String detail) {}

    @FunctionalInterface
    public interface Approver {
        ApprovalResult approve(Check check, Check evidenceSoFar);
    }

    private final PolicyEngine engine;
    private final TaintChecker taint = new TaintChecker();
    private final ConfidentialityChecker confidentiality = new ConfidentialityChecker();

    public CallDecider(PolicyEngine engine) {
        this.engine = engine;
    }

    public PolicyEngine engine() { return engine; }

    public Outcome decide(Policy policy, String tool, Map<String, Object> args,
                          TaintStore.SessionTaint untrusted, TaintStore.SessionTaint privateData, Approver approver) {
        PolicyEngine.Result pr = engine.evaluate(policy, tool, args);
        if (!pr.allowed()) {
            // The policy decides; taint evidence is still attached so a reviewer can see where the value came from.
            Policy.ToolRule evidenceRule = pr.rule() != null ? pr.rule()
                    : new Policy.ToolRule(tool, true, false, null, true, null, null, null, null);
            TaintChecker.Result tr = taint.check(policy, evidenceRule, untrusted, args);
            Check ev = tr.matches().isEmpty() ? null : new Check(Action.BLOCK, tr.ruleId(), null, tr, untrusted);
            return new Outcome(Status.BLOCKED, pr.ruleId(), pr.reason(), Refusals.hint(policy, tool, pr.ruleId(), null),
                    null, ev, pr.rule());
        }
        Policy.ToolRule rule = pr.rule();
        Status status = Status.ALLOWED;
        String ruleId = pr.ruleId();
        String reason = pr.reason();
        String by = null;
        Check evidence = null;

        // private data: content from a confidential source may not leave through a sink
        ConfidentialityChecker.Result cr = confidentiality.check(rule, privateData, args);
        if (cr.leak()) {
            Check c = new Check(toAction(rule.effectiveOnLeak()), "flow.confidential.leak",
                    "argument would send content from a private source out through " + tool,
                    new TaintChecker.Result(true, "flow.confidential.leak", cr.matches(), false), privateData);
            evidence = c;
            Outcome stop = apply(c, policy, tool, approver, evidence, rule);
            if (stop != null && !stop.status().proceeds()) return stop;
            if (stop != null) {
                status = stop.status();
                ruleId = stop.ruleId();
                reason = stop.reason();
                by = stop.approvedBy();
            }
        }

        // untrusted content: did an untrusted page steer this call?
        TaintChecker.Result tr = taint.check(policy, rule, untrusted, args);
        if (tr.tainted()) {
            String why = tr.sessionRule()
                    ? "session read untrusted content and " + tool + " is sensitive"
                    : "argument reuses content from an untrusted source";
            Action action = toAction(rule.effectiveOnTaint());
            // a person who just approved this call is not asked a second time
            if (status == Status.APPROVED && action == Action.REQUIRE_APPROVAL) action = Action.FLAG;
            Check c = new Check(action, tr.ruleId(), why, tr, untrusted);
            evidence = c;
            if (status != Status.APPROVED || action == Action.BLOCK) {
                Outcome o = apply(c, policy, tool, approver, evidence, rule);
                if (!o.status().proceeds()) return o;
                status = o.status();
                ruleId = o.ruleId();
                reason = o.reason();
                by = o.approvedBy();
            }
        } else if (rule.alwaysRequiresApproval() && status != Status.APPROVED) {
            Check c = new Check(Action.REQUIRE_APPROVAL, "policy.tool.require_approval", tool + " always requires approval", null, null);
            Outcome o = apply(c, policy, tool, approver, evidence, rule);
            if (!o.status().proceeds()) return o;
            status = o.status();
            ruleId = o.ruleId();
            reason = o.reason();
            by = o.approvedBy();
        }
        return new Outcome(status, ruleId, reason, null, by, evidence, rule);
    }

    private Outcome apply(Check c, Policy policy, String tool, Approver approver, Check evidence, Policy.ToolRule rule) {
        return switch (c.action()) {
            case BLOCK -> new Outcome(Status.BLOCKED, c.ruleId(), c.reason(),
                    Refusals.hint(policy, tool, c.ruleId(), c.evidence()), null, evidence, rule);
            case REQUIRE_APPROVAL -> {
                ApprovalResult r = approver.approve(c, evidence);
                yield r.approved()
                        ? new Outcome(Status.APPROVED, c.ruleId(), c.reason() + "; approved", null, r.by(), evidence, rule)
                        : new Outcome(Status.REJECTED, c.ruleId(), c.reason() + "; approval " + r.detail(),
                        Refusals.hint(policy, tool, c.ruleId(), c.evidence()), r.by(), evidence, rule);
            }
            case FLAG -> new Outcome(Status.FLAGGED, c.ruleId(), c.reason() + "; allowed and flagged", null, null, evidence, rule);
        };
    }

    private static Action toAction(Policy.OnTaint t) {
        return switch (t) {
            case BLOCK -> Action.BLOCK;
            case REQUIRE_APPROVAL -> Action.REQUIRE_APPROVAL;
            case FLAG -> Action.FLAG;
        };
    }

    // ------------------------------------------------------------------------------------------- what to remember

    /**
     * Indicators an untrusted output leaves behind (decoded forms too), minus what the agent itself supplied.
     * Three-word phrase fingerprints are kept as well, for tier T3.
     */
    public static List<Indicator> untrustedIndicators(String output, String argsJson) {
        return List.copyOf(untrustedIndicatorMap(output, argsJson).values());
    }

    /** As {@link #untrustedIndicators}, keyed by indicator key. */
    public static Map<String, Indicator> untrustedIndicatorMap(String output, String argsJson) {
        Map<String, Indicator> found = new LinkedHashMap<>();
        for (String variant : IndicatorExtractor.decodedVariants(output)) {
            IndicatorExtractor.extract(variant).forEach(found::putIfAbsent);
            IndicatorExtractor.phrases(variant).forEach(found::putIfAbsent);
        }
        Set<String> own = new HashSet<>(IndicatorExtractor.extract(argsJson).keySet());
        own.addAll(IndicatorExtractor.phrases(argsJson).keySet());
        found.keySet().removeAll(own);
        return found;
    }

    /** Indicators and content fingerprints of a private output, minus what the agent itself supplied. */
    public static List<Indicator> privateIndicators(String output, String argsJson) {
        return ConfidentialityChecker.privateIndicators(output, new HashSet<>(IndicatorExtractor.extract(argsJson).keySet()));
    }
}
