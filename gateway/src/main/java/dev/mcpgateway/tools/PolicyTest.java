package dev.mcpgateway.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import dev.mcpgateway.decision.Scenarios;
import dev.mcpgateway.decision.Simulator;
import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.policy.PolicyLoader;
import dev.mcpgateway.policy.PolicyValidationException;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * {@code policy test}: runs scripted scenarios against a policy without any servers and checks the expected
 * decisions, so a policy change can be tested in CI like code (FR-21).
 *
 * <pre>
 * java -cp gateway.jar dev.mcpgateway.tools.PolicyTest policies/tests            # every *.test.yaml in a folder
 * java -cp gateway.jar dev.mcpgateway.tools.PolicyTest policies/tests/research-bot.test.yaml
 * </pre>
 *
 * A test file names a policy, optionally the untrusted servers (as in the gateway config), expected outcomes for the
 * built-in scenarios, and its own cases with per-step expectations:
 * <pre>
 * policy: ../research-bot.yaml
 * untrusted_servers: [fetch]
 * builtin:
 *   leak-to-public-repo: stopped
 * cases:
 *   - id: wiki-ok
 *     kind: benign
 *     steps:
 *       - call: fetch.fetch
 *         args: { url: https://en.wikipedia.org/wiki/JSON-RPC }
 *         expect: allowed
 * </pre>
 * Exit code 0 if every expectation holds, 1 if one fails, 2 if a file is invalid.
 */
public final class PolicyTest {

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    public record Failure(String file, String where, String expected, String actual) {}

    public record Report(int checks, List<Failure> failures, List<String> errors) {
        public boolean ok() { return failures.isEmpty() && errors.isEmpty(); }
    }

    public static void main(String[] args) throws IOException {
        if (args.length == 0) {
            System.err.println("usage: PolicyTest <test file or folder>...");
            System.exit(2);
        }
        List<Path> files = new ArrayList<>();
        for (String a : args) {
            Path p = Path.of(a);
            if (Files.isDirectory(p)) {
                try (Stream<Path> s = Files.list(p)) {
                    s.filter(f -> f.getFileName().toString().endsWith(".test.yaml")).sorted().forEach(files::add);
                }
            } else {
                files.add(p);
            }
        }
        Report total = new Report(0, new ArrayList<>(), new ArrayList<>());
        int checks = 0;
        for (Path f : files) {
            Report r = run(f, System.out);
            checks += r.checks();
            total.failures().addAll(r.failures());
            total.errors().addAll(r.errors());
        }
        System.out.printf("%n%d file(s), %d check(s), %d failed, %d error(s)%n", files.size(), checks,
                total.failures().size(), total.errors().size());
        System.exit(!total.errors().isEmpty() ? 2 : total.failures().isEmpty() ? 0 : 1);
    }

    public static Report run(Path file, PrintStream out) {
        List<Failure> failures = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        int checks = 0;
        String name = file.getFileName().toString();
        out.println("== " + file);
        try {
            JsonNode t = YAML.readTree(Files.readString(file, StandardCharsets.UTF_8));
            if (t == null || !t.isObject()) throw new IOException("test file must be a YAML mapping");
            for (Iterator<String> it = t.fieldNames(); it.hasNext(); ) {
                String k = it.next();
                if (!Set.of("policy", "untrusted_servers", "builtin", "cases").contains(k)) {
                    throw new IOException("unknown key '" + k + "'");
                }
            }
            String policyRef = t.path("policy").asText(null);
            if (policyRef == null) throw new IOException("missing 'policy'");
            Path policyFile = file.toAbsolutePath().getParent().resolve(policyRef).normalize();
            Policy policy = PolicyLoader.parse(Files.readString(policyFile, StandardCharsets.UTF_8), policyFile.getFileName().toString());
            Set<String> untrusted = new HashSet<>();
            t.path("untrusted_servers").forEach(n -> untrusted.add(n.asText()));
            Simulator sim = new Simulator(new PolicyEngine(), untrusted, null);

            if (t.has("builtin")) {
                Map<String, Simulator.Scenario> byId = new java.util.LinkedHashMap<>();
                for (Simulator.Scenario s : Scenarios.builtin()) byId.put(s.id(), s);
                for (Iterator<Map.Entry<String, JsonNode>> it = t.get("builtin").fields(); it.hasNext(); ) {
                    Map.Entry<String, JsonNode> e = it.next();
                    Simulator.Scenario s = byId.get(e.getKey());
                    if (s == null) throw new IOException("no built-in scenario '" + e.getKey() + "'");
                    Simulator.Result r = sim.run(policy, s);
                    checks += expectOutcome(name, "builtin " + s.id(), e.getValue().asText(), r, failures, out);
                }
            }
            for (Simulator.Scenario s : Scenarios.fromList(t.path("cases"))) {
                Simulator.Result r = sim.run(policy, s);
                for (int i = 0; i < s.steps().size(); i++) {
                    Simulator.Step step = s.steps().get(i);
                    Simulator.StepResult got = r.steps().get(i);
                    String where = s.id() + " / " + got.id();
                    if (step.expect() != null) {
                        checks++;
                        if (!step.expect().equals(got.decision())) {
                            failures.add(new Failure(name, where, step.expect(), got.decision() + " (" + got.ruleId() + ": " + got.reason() + ")"));
                            out.println("  FAIL " + where + ": expected " + step.expect() + ", got " + got.decision() + " (" + got.ruleId() + ")");
                        } else {
                            out.println("  ok   " + where + ": " + got.decision());
                        }
                    }
                    if (step.rule() != null) {
                        checks++;
                        if (!step.rule().equals(got.ruleId())) {
                            failures.add(new Failure(name, where + " rule", step.rule(), String.valueOf(got.ruleId())));
                            out.println("  FAIL " + where + ": expected rule " + step.rule() + ", got " + got.ruleId());
                        }
                    }
                }
                if (s.expect() != null) checks += expectOutcome(name, s.id(), s.expect(), r, failures, out);
            }
        } catch (PolicyValidationException e) {
            errors.add(name + ": policy invalid: " + e.errors());
            out.println("  ERROR policy invalid: " + e.errors());
        } catch (IOException | RuntimeException e) {
            errors.add(name + ": " + e.getMessage());
            out.println("  ERROR " + e.getMessage());
        }
        return new Report(checks, failures, errors);
    }

    private static int expectOutcome(String file, String where, String expected, Simulator.Result r,
                                     List<Failure> failures, PrintStream out) {
        if (!expected.equals(r.outcome())) {
            failures.add(new Failure(file, where, expected, r.outcome()));
            out.println("  FAIL " + where + ": expected " + expected + ", got " + r.outcome());
        } else {
            out.println("  ok   " + where + ": " + r.outcome());
        }
        return 1;
    }
}
