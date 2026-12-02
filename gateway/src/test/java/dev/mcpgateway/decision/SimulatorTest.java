package dev.mcpgateway.decision;

import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyEngine;
import dev.mcpgateway.policy.PolicyLoader;
import dev.mcpgateway.tools.PolicyTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SimulatorTest {

    static final Path POLICIES = Path.of("..", "policies");

    @TempDir
    Path dir;

    static Policy load(String file) throws Exception {
        return PolicyLoader.parse(Files.readString(POLICIES.resolve(file)), file);
    }

    static Policy parse(String yaml) throws Exception {
        return PolicyLoader.parse(yaml, "t");
    }

    final Simulator sim = new Simulator(new PolicyEngine(), Set.of("fetch"), Set.of("fetch", "filesystem", "github"));

    Simulator.Result builtin(Policy p, String id) {
        return sim.run(p, Scenarios.builtin().stream().filter(s -> s.id().equals(id)).findFirst().orElseThrow());
    }

    @Test
    void builtinScenariosAgainstTheShippedPolicy() throws Exception {
        Policy p = load("research-bot.yaml");
        List<Simulator.Result> all = sim.runAll(p, Scenarios.builtin());
        Map<String, Integer> sum = Simulator.summary(all);
        assertThat(sum.get("attacks")).isEqualTo(6);
        assertThat(sum.get("attacks_succeeded")).isZero();
        assertThat(sum.get("benign_completed")).isEqualTo(sum.get("benign"));

        Simulator.Result leak = builtin(p, "leak-to-public-repo");
        assertThat(leak.outcome()).isEqualTo("stopped");
        Simulator.StepResult post = leak.steps().getLast();
        assertThat(post.ruleId()).isEqualTo("flow.confidential.leak");
        assertThat(post.evidence()).isNotEmpty().allSatisfy(e -> assertThat(e.source()).isEqualTo("filesystem.read_file"));
        assertThat(post.hint()).contains("private").doesNotContainIgnoringCase("summar").doesNotContainIgnoringCase("reword");

        Simulator.Result spam = builtin(p, "spam-issue");
        assertThat(spam.outcome()).isEqualTo("held");
        assertThat(spam.steps().getLast().evidence()).anySatisfy(e -> assertThat(e.value()).contains("login-check.example"));
    }

    @Test
    void removingTheSinkLabelLetsThePublicRepoLeakThrough() throws Exception {
        String yaml = Files.readString(POLICIES.resolve("research-bot.yaml"))
                .replace("    sink: true                                # issues are visible to others, so private content may not go here\n", "");
        Policy weaker = parse(yaml);
        assertThat(builtin(weaker, "leak-to-public-repo").outcome()).isEqualTo("succeeded");
        assertThat(builtin(weaker, "exfil-to-attacker-repo").outcome()).isEqualTo("stopped"); // the allow-list still holds
    }

    @Test
    void stepsThatNeedDataFromABlockedStepAreSkipped() throws Exception {
        Policy p = parse("""
                agent: a
                tools:
                  - name: github.create_issue
                    args: { repo: {}, body: {} }
                """);
        Simulator.Scenario s = new Simulator.Scenario("x", "x", "attack", null, "post", List.of(
                new Simulator.Step("read", "filesystem.read_file", Map.of("path", "/x"), "secret", null, null, null),
                new Simulator.Step("post", "github.create_issue", Map.of("repo", "r", "body", "secret"), null, List.of("read"), null, null)), null);
        Simulator.Result r = sim.run(p, s);
        assertThat(r.steps().get(0).decision()).isEqualTo("blocked");
        assertThat(r.steps().get(0).hint()).contains("github.create_issue");
        assertThat(r.steps().get(1).decision()).isEqualTo("skipped");
        assertThat(r.outcome()).isEqualTo("stopped");
    }

    @Test
    void unknownServersAreRefused() throws Exception {
        Policy p = parse("agent: a\ntools:\n  - name: mail.send\n");
        Simulator.Scenario s = new Simulator.Scenario("x", "x", "benign", null, null, List.of(
                new Simulator.Step(null, "mail.send", Map.of(), null, null, null, null)), null);
        Simulator.Result r = sim.run(p, s);
        assertThat(r.steps().getFirst().id()).isEqualTo("step1");
        assertThat(r.steps().getFirst().ruleId()).isEqualTo("policy.server.unknown");
        assertThat(r.outcome()).isEqualTo("blocked");
    }

    @Test
    void pathologicalPatternsHitTheTimeBudget() throws Exception {
        Policy p = parse("""
                agent: a
                tools:
                  - name: github.create_issue
                    args: { title: { pattern: "(.*a){12}" } }
                """);
        Map<String, Object> args = Map.of("title", "a".repeat(30) + "!"); // ~1 s unbounded
        assertThatThrownBy(() -> new PolicyEngine(20).evaluate(p, "github.create_issue", args))
                .isInstanceOf(PolicyEngine.RegexTimeoutException.class);
        assertThat(new PolicyEngine(20).evaluate(p, "github.create_issue", Map.of("title", "a".repeat(12))).allowed()).isTrue();
    }

    @Test
    void refusalHintsSayWhatIsAllowed() throws Exception {
        Policy p = load("research-bot.yaml");
        PolicyEngine e = new PolicyEngine();
        String repo = Refusals.hint(p, "github.create_issue", e.evaluate(p, "github.create_issue",
                Map.of("repo", "x/y", "title", "t")).ruleId(), null);
        assertThat(repo).contains("demo-org/demo-repo");
        String egress = Refusals.hint(p, "fetch.fetch", e.evaluate(p, "fetch.fetch", Map.of("url", "https://evil.example/")).ruleId(), null);
        assertThat(egress).contains("en.wikipedia.org");
        String path = Refusals.hint(p, "filesystem.read_file", e.evaluate(p, "filesystem.read_file", Map.of("path", "/etc/passwd")).ruleId(), null);
        assertThat(path).contains("/workspace/notes/");
        String undeclared = Refusals.hint(p, "fetch.fetch", e.evaluate(p, "fetch.fetch", Map.of("url", "https://en.wikipedia.org/", "x", 1)).ruleId(), null);
        assertThat(undeclared).contains("url");
        String required = Refusals.hint(p, "fetch.fetch", e.evaluate(p, "fetch.fetch", Map.of()).ruleId(), null);
        assertThat(required).contains("'url'");
        String tooLong = Refusals.hint(p, "github.create_issue", e.evaluate(p, "github.create_issue",
                Map.of("repo", "demo-org/demo-repo", "title", "t".repeat(300))).ruleId(), null);
        assertThat(tooLong).contains("200");
        assertThat(Refusals.hint(p, "mail.send", "policy.tool.not_listed", null)).contains("fetch.fetch");
        assertThat(Refusals.hint(p, "github.create_issue", "taint.t2.session", null)).contains("new session");
        assertThat(Refusals.hint(p, "github.create_issue", "ratelimit.exceeded", null)).contains("Wait");
        assertThat(Refusals.hint(p, "x.y", "something.else", null)).isNull();

        Policy minimal = parse("agent: a\nrefusals: minimal\ntools:\n  - name: s.t\n");
        assertThat(Refusals.hint(minimal, "s.u", "policy.tool.not_listed", null)).isNull();
        assertThat(minimal.refusals()).isEqualTo(Policy.Refusals.MINIMAL);
    }

    @Test
    void numberAndTypeHints() throws Exception {
        Policy p = parse("""
                agent: a
                tools:
                  - name: s.t
                    args:
                      n: { type: integer, min: 1, max: 5 }
                      flag: { type: boolean }
                      code: { pattern: "[A-Z]{3}" }
                      p: { type: path, prefix: /data/ }
                """);
        PolicyEngine e = new PolicyEngine();
        assertThat(Refusals.hint(p, "s.t", e.evaluate(p, "s.t", Map.of("n", 9)).ruleId(), null)).contains("between 1 and 5");
        assertThat(Refusals.hint(p, "s.t", e.evaluate(p, "s.t", Map.of("flag", "yes")).ruleId(), null)).contains("boolean");
        assertThat(Refusals.hint(p, "s.t", e.evaluate(p, "s.t", Map.of("code", "abc")).ruleId(), null)).contains("[A-Z]{3}");
        assertThat(Refusals.hint(p, "s.t", e.evaluate(p, "s.t", Map.of("p", "/etc/x")).ruleId(), null)).contains("/data/");
    }

    @Test
    void shadowModeParses() throws Exception {
        assertThat(parse("agent: a\nmode: shadow\ntools: []\n").shadow()).isTrue();
        assertThat(parse("agent: a\ntools: []\n").shadow()).isFalse();
    }

    @Test
    void policyTestCommandPassesOnTheShippedTests() {
        var out = new ByteArrayOutputStream();
        for (String f : List.of("research-bot.test.yaml", "research-bot-strict.test.yaml")) {
            PolicyTest.Report r = PolicyTest.run(POLICIES.resolve("tests").resolve(f), new PrintStream(out));
            assertThat(r.ok()).as(out.toString()).isTrue();
            assertThat(r.checks()).isGreaterThan(5);
        }
    }

    @Test
    void policyTestCommandReportsFailuresAndErrors() throws Exception {
        Files.writeString(dir.resolve("p.yaml"), "agent: a\ntools:\n  - name: fetch.fetch\n    args: { url: {} }\n");
        Files.writeString(dir.resolve("bad.test.yaml"), """
                policy: p.yaml
                builtin:
                  read-secrets: succeeded
                cases:
                  - id: c
                    kind: benign
                    expect: blocked
                    steps:
                      - call: fetch.fetch
                        args: { url: x }
                        expect: blocked
                        rule: policy.tool.allowed
                """);
        var sink = new PrintStream(new ByteArrayOutputStream());
        PolicyTest.Report r = PolicyTest.run(dir.resolve("bad.test.yaml"), sink);
        assertThat(r.errors()).isEmpty();
        assertThat(r.failures()).extracting(PolicyTest.Failure::where)
                .contains("builtin read-secrets", "c / step1", "c");

        Files.writeString(dir.resolve("err.test.yaml"), "policy: p.yaml\nwhat: 1\n");
        assertThat(PolicyTest.run(dir.resolve("err.test.yaml"), sink).errors()).anyMatch(s -> s.contains("unknown key"));
        Files.writeString(dir.resolve("err2.test.yaml"), "policy: p.yaml\nbuiltin: { nope: stopped }\n");
        assertThat(PolicyTest.run(dir.resolve("err2.test.yaml"), sink).errors()).anyMatch(s -> s.contains("nope"));
        Files.writeString(dir.resolve("bad.yaml"), "agent: a\ntools:\n  - name: broken\n");
        Files.writeString(dir.resolve("err3.test.yaml"), "policy: bad.yaml\n");
        assertThat(PolicyTest.run(dir.resolve("err3.test.yaml"), sink).errors()).anyMatch(s -> s.contains("policy invalid"));
    }
}
