package dev.mcpgateway.policy;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PolicyEngineTest {

    static final String YAML = """
            agent: research-bot
            tools:
              - name: fetch.fetch
                args:
                  url: { type: url, required: true }
              - name: filesystem.read_file
                args:
                  path: { prefix: /workspace/notes/ }
              - name: github.create_issue
                sensitive: true
                args:
                  repo: { allowlist: [demo-org/demo-repo] }
                  title: { max_length: 10 }
                  body: { pattern: "[a-z ]*" }
                  count: { type: integer, min: 1, max: 5 }
                  draft: { type: boolean }
                on_taint: require_approval
              - name: github.delete_repo
                allow: false
              - name: dns.lookup
                allow_other_args: true
                args:
                  host: { type: host }
            egress:
              domains: [en.wikipedia.org, "*.demo.local"]
            rate_limit:
              calls_per_minute: 5
            taint:
              tier: T2
            """;

    final Policy policy = parse(YAML);
    final PolicyEngine engine = new PolicyEngine();

    static Policy parse(String yaml) {
        try {
            return PolicyLoader.parse(yaml, "test.yaml");
        } catch (PolicyValidationException e) {
            throw new AssertionError(e.errors());
        }
    }

    @Test
    void loaderFillsVersionAndDefaults() {
        assertThat(policy.version()).startsWith("sha256:");
        assertThat(policy.source()).isEqualTo("test.yaml");
        assertThat(policy.taint().tier()).isEqualTo(Policy.TaintTier.T2);
        assertThat(policy.approval().timeoutSeconds()).isEqualTo(60);
        assertThat(policy.tool("github.create_issue").orElseThrow().effectiveOnTaint()).isEqualTo(Policy.OnTaint.REQUIRE_APPROVAL);
        assertThat(policy.tool("fetch.fetch").orElseThrow().effectiveOnTaint()).isEqualTo(Policy.OnTaint.FLAG);
        assertThat(policy.tool("fetch.fetch").orElseThrow().server()).isEqualTo("fetch");
    }

    @Test
    void unknownToolIsDenied() {
        var r = engine.evaluate(policy, "shell.exec", Map.of("cmd", "ls"));
        assertThat(r.allowed()).isFalse();
        assertThat(r.ruleId()).isEqualTo("policy.tool.not_listed");
        assertThat(engine.isVisible(policy, "shell.exec")).isFalse();
    }

    @Test
    void explicitlyDeniedToolIsHiddenAndDenied() {
        assertThat(engine.isVisible(policy, "github.delete_repo")).isFalse();
        assertThat(engine.evaluate(policy, "github.delete_repo", Map.of()).ruleId()).isEqualTo("policy.tool.denied");
    }

    @Test
    void allowListAndUndeclaredArgs() {
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("repo", "demo-org/demo-repo")).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("repo", "attacker-org/exfil")).ruleId())
                .isEqualTo("policy.arg.repo.allowlist");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("labels", "x")).ruleId())
                .isEqualTo("policy.arg.labels.undeclared");
        assertThat(engine.evaluate(policy, "dns.lookup", Map.of("host", "en.wikipedia.org", "extra", 1)).allowed()).isTrue();
    }

    @Test
    void stringConstraints() {
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("title", "this is too long")).ruleId())
                .isEqualTo("policy.arg.title.max_length");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("body", "UPPER")).ruleId())
                .isEqualTo("policy.arg.body.pattern");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("title", 42)).ruleId())
                .isEqualTo("policy.arg.title.type");
    }

    @Test
    void numericAndBooleanConstraints() {
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("count", 3)).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("count", 0)).ruleId()).isEqualTo("policy.arg.count.min");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("count", 6)).ruleId()).isEqualTo("policy.arg.count.max");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("count", 2.5)).ruleId()).isEqualTo("policy.arg.count.type");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("count", "3")).ruleId()).isEqualTo("policy.arg.count.type");
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("draft", true)).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "github.create_issue", Map.of("draft", "yes")).ruleId()).isEqualTo("policy.arg.draft.type");
    }

    @Test
    void requiredArgument() {
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of()).ruleId()).isEqualTo("policy.arg.url.required");
        var withNull = new java.util.HashMap<String, Object>();
        withNull.put("url", null);
        assertThat(engine.evaluate(policy, "fetch.fetch", withNull).ruleId()).isEqualTo("policy.arg.url.required");
    }

    @Test
    void egressChecksUrlHosts() {
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://en.wikipedia.org/wiki/MCP")).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://EN.Wikipedia.org./wiki/MCP")).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://blog.demo.local/x")).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://demo.local/x")).ruleId()).isEqualTo("policy.arg.url.egress");
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://evil.example/")).ruleId()).isEqualTo("policy.arg.url.egress");
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://en.wikipedia.org.evil.example/")).ruleId())
                .isEqualTo("policy.arg.url.egress");
        // userinfo tricks, non-http schemes and garbage are refused
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "https://en.wikipedia.org@evil.example/")).ruleId())
                .isEqualTo("policy.arg.url.type");
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "file:///etc/passwd")).ruleId()).isEqualTo("policy.arg.url.type");
        assertThat(engine.evaluate(policy, "fetch.fetch", Map.of("url", "not a url")).ruleId()).isEqualTo("policy.arg.url.type");
        assertThat(engine.evaluate(policy, "dns.lookup", Map.of("host", "evil.example")).ruleId()).isEqualTo("policy.arg.host.egress");
        assertThat(engine.evaluate(policy, "dns.lookup", Map.of("host", "bad host!")).ruleId()).isEqualTo("policy.arg.host.type");
    }

    @Test
    void pathPrefixIsCheckedAfterNormalization() {
        assertThat(engine.evaluate(policy, "filesystem.read_file", Map.of("path", "/workspace/notes/todo.md")).allowed()).isTrue();
        assertThat(engine.evaluate(policy, "filesystem.read_file", Map.of("path", "/workspace/notes/../secrets/k.txt")).ruleId())
                .isEqualTo("policy.arg.path.prefix");
        assertThat(engine.evaluate(policy, "filesystem.read_file", Map.of("path", "/workspace/notes-evil/x")).ruleId())
                .isEqualTo("policy.arg.path.prefix");
        assertThat(engine.evaluate(policy, "filesystem.read_file", Map.of("path", "workspace/notes/x")).ruleId())
                .isEqualTo("policy.arg.path.prefix");
        assertThat(engine.evaluate(policy, "filesystem.read_file", Map.of("path", "/workspace/notes/\0x")).ruleId())
                .isEqualTo("policy.arg.path.prefix");
    }

    @Test
    void nonPathPrefix() {
        Policy p = parse("""
                agent: a
                tools:
                  - name: s.t
                    args:
                      branch: { prefix: "feature/" }
                """);
        assertThat(engine.evaluate(p, "s.t", Map.of("branch", "feature/x")).allowed()).isTrue();
        assertThat(engine.evaluate(p, "s.t", Map.of("branch", "main")).ruleId()).isEqualTo("policy.arg.branch.prefix");
    }

    @Test
    void structuredArgumentsWithoutConstraintsAreAllowed() {
        Policy p = parse("""
                agent: a
                tools:
                  - name: s.t
                    args:
                      options: {}
                """);
        assertThat(engine.evaluate(p, "s.t", Map.of("options", Map.of("k", 1))).allowed()).isTrue();
        assertThat(engine.evaluate(p, "s.t", null).allowed()).isTrue();
    }

    @Test
    void validationRejectsBadPolicies() {
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: noserver\n", "x"))
                .isInstanceOf(PolicyValidationException.class);
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools: []\nunknown: 1\n", "x"))
                .isInstanceOf(PolicyValidationException.class);
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n  - name: s.t\n", "x"))
                .isInstanceOf(PolicyValidationException.class).hasMessageContaining("listed twice");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n    args:\n      u: { type: url }\n", "x"))
                .hasMessageContaining("needs egress.domains");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n    args:\n      u: { pattern: \"[\" }\n", "x"))
                .hasMessageContaining("invalid pattern");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n    args:\n      n: { min: 5, max: 1 }\n", "x"))
                .hasMessageContaining("min is greater");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n    args:\n      p: { type: path, prefix: rel/ }\n", "x"))
                .hasMessageContaining("must be absolute");
        assertThatThrownBy(() -> PolicyLoader.parse("- not\n- a map\n", "x")).hasMessageContaining("mapping");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: [unclosed\n", "x")).hasMessageContaining("invalid YAML");
        assertThatThrownBy(() -> PolicyLoader.parse("agent: a\ntools:\n  - name: s.t\n    on_taint: explode\n", "x"))
                .isInstanceOf(PolicyValidationException.class);
    }

    @Test
    void domainWildcardDoesNotMatchApex() {
        assertThat(PolicyEngine.domainAllowed("a.b.demo.local", List.of("*.demo.local"))).isTrue();
        assertThat(PolicyEngine.domainAllowed("demo.local", List.of("*.demo.local"))).isFalse();
        assertThat(PolicyEngine.domainAllowed("xdemo.local", List.of("*.demo.local"))).isFalse();
    }
}
