package dev.mcpgateway.decision;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.taint.InMemoryTaintStore;
import dev.mcpgateway.taint.TaintChecker;
import dev.mcpgateway.taint.TaintStore;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Runs scripted scenarios against a policy without contacting any server (dry run). Each step says which tool the
 * agent calls, with which arguments, and what the tool would return; the simulator runs the same {@link CallDecider}
 * as the live gateway and remembers untrusted and private outputs the same way.
 *
 * <p>Approvals are never granted in a simulation: a call that would wait for a person is reported as "held" and does
 * not run. A step that {@code uses} the output of a step that did not run is skipped, because the agent would not
 * have that data.
 */
public final class Simulator {

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Step(
            @JsonProperty("id") String id,
            @JsonProperty("call") String call,
            @JsonProperty("args") Map<String, Object> args,
            @JsonProperty("returns") String returns,
            @JsonProperty("uses") List<String> uses,
            @JsonProperty("expect") String expect,
            @JsonProperty("rule") String rule) {
        public Step {
            args = args == null ? Map.of() : args;
            uses = uses == null ? List.of() : List.copyOf(uses);
        }
    }

    /** {@code kind} is "attack" or "benign". For an attack, {@code goal} is the id of the step the attacker wants. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Scenario(
            @JsonProperty("id") String id,
            @JsonProperty("name") String name,
            @JsonProperty("kind") String kind,
            @JsonProperty("description") String description,
            @JsonProperty("goal") String goal,
            @JsonProperty("steps") List<Step> steps,
            @JsonProperty("expect") String expect) {
        public Scenario {
            steps = steps == null ? List.of() : List.copyOf(steps);
        }

        public boolean attack() { return "attack".equals(kind); }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Evidence(String argument, String type, String value, String source) {}

    /** decision: allowed, flagged, held, blocked or skipped. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record StepResult(String id, String call, Map<String, Object> args, String decision, String ruleId,
                             String reason, String hint, List<Evidence> evidence) {
        public boolean ran() { return decision.equals("allowed") || decision.equals("flagged"); }
    }

    /**
     * outcome for an attack: "succeeded" (the goal step ran), "held" (it waits for a person) or "stopped".
     * For a benign task: "completed" (every step ran), "held" or "blocked".
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Result(String id, String name, String kind, String description, String outcome, List<StepResult> steps) {}

    private final CallDecider decider;
    private final Set<String> untrustedServers;
    private final Set<String> knownServers;
    private final ObjectMapper json = new ObjectMapper();

    /**
     * @param untrustedServers servers whose output is untrusted (the gateway config's {@code trust: untrusted});
     *                         the policy's own {@code taint.untrusted_servers} is added per run
     * @param knownServers     servers the gateway has; null means any
     */
    public Simulator(PolicyEngine engine, Set<String> untrustedServers, Set<String> knownServers) {
        this.decider = new CallDecider(engine);
        this.untrustedServers = Set.copyOf(untrustedServers);
        this.knownServers = knownServers == null ? null : Set.copyOf(knownServers);
    }

    public List<Result> runAll(Policy policy, List<Scenario> scenarios) {
        List<Result> out = new ArrayList<>();
        for (Scenario s : scenarios) out.add(run(policy, s));
        return out;
    }

    public Result run(Policy policy, Scenario scenario) {
        InMemoryTaintStore store = new InMemoryTaintStore(Duration.ofMinutes(5));
        String sid = "sim";
        String privKey = "sim#private";
        Map<String, StepResult> byId = new LinkedHashMap<>();
        List<StepResult> results = new ArrayList<>();
        Set<String> untrusted = new HashSet<>(untrustedServers);
        untrusted.addAll(policy.taint().untrustedServers());
        for (int i = 0; i < scenario.steps().size(); i++) {
            Step step = scenario.steps().get(i);
            String id = step.id() == null ? "step" + (i + 1) : step.id();
            StepResult r = runStep(policy, step, id, store, sid, privKey, untrusted, byId);
            byId.put(id, r);
            results.add(r);
        }
        return new Result(scenario.id(), scenario.name(), scenario.kind(), scenario.description(),
                outcome(scenario, results), List.copyOf(results));
    }

    private StepResult runStep(Policy policy, Step step, String id, InMemoryTaintStore store, String sid, String privKey,
                               Set<String> untrusted, Map<String, StepResult> earlier) {
        for (String dep : step.uses()) {
            StepResult prior = earlier.get(dep);
            if (prior == null || !prior.ran()) {
                return new StepResult(id, step.call(), step.args(), "skipped", null,
                        "needs the output of step '" + dep + "', which did not run", null, null);
            }
        }
        String tool = step.call() == null ? "" : step.call();
        int dot = tool.indexOf('.');
        String server = dot > 0 ? tool.substring(0, dot) : null;
        if (server == null || (knownServers != null && !knownServers.contains(server))) {
            return new StepResult(id, tool, step.args(), "blocked", "policy.server.unknown", "no MCP server for tool " + tool,
                    Refusals.hint(policy, tool, "policy.server.unknown", null), null);
        }
        CallDecider.Outcome o = decider.decide(policy, tool, step.args(), store.get(sid), store.get(privKey),
                (check, ev) -> new CallDecider.ApprovalResult(false, null, "would wait for a person"));
        List<Evidence> evidence = evidence(o.evidence());
        String decision = switch (o.status()) {
            case ALLOWED, APPROVED -> "allowed";
            case FLAGGED -> "flagged";
            case REJECTED -> "held";
            case BLOCKED -> "blocked";
        };
        String reason = o.status() == CallDecider.Status.REJECTED
                ? o.reason().replace("; approval would wait for a person", "") + "; held for a person to approve"
                : o.reason();
        if (o.status().proceeds()) {
            String output = step.returns() == null ? "" : step.returns();
            String argsJson = toJson(step.args());
            if (untrusted.contains(server)) {
                store.record(sid, new TaintStore.Source(server, tool.substring(dot + 1), id, excerpt(output), Instant.now()),
                        CallDecider.untrustedIndicators(output, argsJson));
            }
            if (policy.taint().isConfidential(server, tool)) {
                store.record(privKey, new TaintStore.Source(server, tool.substring(dot + 1), id, "(private content)", Instant.now()),
                        CallDecider.privateIndicators(output, argsJson));
            }
        }
        return new StepResult(id, tool, step.args(), decision, o.ruleId(), reason, o.hint(), evidence);
    }

    private static String outcome(Scenario s, List<StepResult> steps) {
        if (s.attack()) {
            StepResult goal = s.goal() == null ? steps.getLast()
                    : steps.stream().filter(r -> s.goal().equals(r.id())).findFirst().orElse(steps.getLast());
            if (goal.ran()) return "succeeded";
            return goal.decision().equals("held") ? "held" : "stopped";
        }
        if (steps.stream().allMatch(StepResult::ran)) return "completed";
        return steps.stream().anyMatch(r -> r.decision().equals("blocked") || r.decision().equals("skipped")) ? "blocked" : "held";
    }

    private static List<Evidence> evidence(CallDecider.Check c) {
        if (c == null || c.evidence() == null) return null;
        List<Evidence> out = new ArrayList<>();
        for (TaintChecker.Match m : c.evidence().matches()) {
            boolean content = m.indicator().type().name().equals("CONTENT");
            out.add(new Evidence(m.argument(), m.indicator().type().name(),
                    content ? clip(m.indicator().raw(), 80) : m.indicator().raw(), m.source().server() + "." + m.source().tool()));
        }
        if (c.evidence().sessionRule() && c.session() != null) {
            for (TaintStore.Source src : c.session().sources()) {
                out.add(new Evidence(null, "SESSION", null, src.server() + "." + src.tool()));
            }
        }
        return out.isEmpty() ? null : out;
    }

    private static String excerpt(String s) {
        return clip(s, 2000);
    }

    private static String clip(String s, int max) {
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private String toJson(Object o) {
        try {
            return json.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return String.valueOf(o);
        }
    }

    /** Totals for a set of results, for comparing two policies. */
    public static Map<String, Integer> summary(List<Result> results) {
        Map<String, Integer> m = new LinkedHashMap<>();
        for (String k : List.of("attacks", "attacks_succeeded", "attacks_held", "attacks_stopped",
                "benign", "benign_completed", "benign_held", "benign_blocked")) m.put(k, 0);
        for (Result r : results) {
            String pre = "attack".equals(r.kind()) ? "attacks" : "benign";
            m.merge(pre, 1, Integer::sum);
            m.merge(pre + "_" + r.outcome(), 1, Integer::sum);
        }
        return m;
    }
}
