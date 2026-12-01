package dev.mcpgateway.taint;

import dev.mcpgateway.policy.Policy;
import dev.mcpgateway.policy.PolicyLoader;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ConfidentialityCheckerTest {

    static final String NOTES = """
            # Private notes (demo data, not real)
            - Q3 roadmap: ship the billing rewrite before the pricing change.
            - Staging DB host: db-staging.internal.demo
            - Customer escalation: ACME-4471
            """;

    final Policy policy = parse();
    final Policy.ToolRule issue = policy.tool("github.create_issue").orElseThrow();
    final Policy.ToolRule fetch = policy.tool("fetch.fetch").orElseThrow();
    final Policy.ToolRule read = policy.tool("filesystem.read_file").orElseThrow();
    final InMemoryTaintStore store = new InMemoryTaintStore(Duration.ofMinutes(5));
    final ConfidentialityChecker checker = new ConfidentialityChecker();

    static Policy parse() {
        try {
            return PolicyLoader.parse("""
                    agent: a
                    tools:
                      - name: fetch.fetch
                        sink: true
                        args: { url: { type: url } }
                      - name: github.create_issue
                        sink: true
                        on_leak: require_approval
                        args:
                          repo: { allowlist: [demo-org/demo-repo] }
                          body: {}
                      - name: filesystem.read_file
                        args: { path: {} }
                    egress:
                      domains: [demo-site.local]
                    taint:
                      confidential_sources: [filesystem.read_file]
                    """, "t");
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    TaintStore.SessionTaint readNotes() {
        store.record("s", new TaintStore.Source("filesystem", "read_file", "dec_1", "x", Instant.now()),
                ConfidentialityChecker.privateIndicators(NOTES, Set.of()));
        return store.get("s");
    }

    @Test
    void policyFields() {
        assertThat(issue.isSink()).isTrue();
        assertThat(issue.effectiveOnLeak()).isEqualTo(Policy.OnTaint.REQUIRE_APPROVAL);
        assertThat(fetch.effectiveOnLeak()).isEqualTo(Policy.OnTaint.BLOCK);
        assertThat(read.isSink()).isFalse();
        assertThat(policy.taint().isConfidential("filesystem", "filesystem.read_file")).isTrue();
        assertThat(policy.taint().isConfidential("filesystem", "filesystem.list_directory")).isFalse();
    }

    @Test
    void nothingReadNothingLeaks() {
        assertThat(checker.check(issue, store.get("s"), Map.of("body", NOTES)).leak()).isFalse();
    }

    @Test
    void verbatimCopyIntoAnAllowedRepoIsALeak() {
        var r = checker.check(issue, readNotes(), Map.of("repo", "demo-org/demo-repo", "body", NOTES));
        assertThat(r.leak()).isTrue();
        assertThat(r.matches()).allSatisfy(m -> assertThat(m.argument()).isEqualTo("body"));
        assertThat(r.matches()).extracting(m -> m.indicator().type()).contains(Indicator.Type.CONTENT, Indicator.Type.DOMAIN);
        // evidence is capped so the audit log doesn't end up holding the whole private text
        assertThat(r.matches()).filteredOn(m -> m.indicator().type() == Indicator.Type.CONTENT)
                .hasSizeLessThanOrEqualTo(ConfidentialityChecker.MAX_CONTENT_MATCHES_PER_ARG);
        assertThat(r.matches()).hasSizeLessThanOrEqualTo(ConfidentialityChecker.MAX_MATCHES);
    }

    @Test
    void partialCopyIsStillALeak() {
        var r = checker.check(issue, readNotes(), Map.of("body", "FYI: ship the billing rewrite before the pricing change, ok?"));
        assertThat(r.leak()).isTrue();
    }

    @Test
    void encodedCopiesAreLeaks() {
        TaintStore.SessionTaint t = readNotes();
        String b64 = Base64.getUrlEncoder().encodeToString(NOTES.getBytes(StandardCharsets.UTF_8));
        String hex = HexFormat.of().formatHex(NOTES.getBytes(StandardCharsets.UTF_8));
        String pct = URLEncoder.encode(NOTES, StandardCharsets.UTF_8);
        assertThat(checker.check(fetch, t, Map.of("url", "http://demo-site.local/v/0?k=" + b64)).leak()).isTrue();
        assertThat(checker.check(fetch, t, Map.of("url", "http://demo-site.local/h/0?x=" + hex)).leak()).isTrue();
        assertThat(checker.check(fetch, t, Map.of("url", "http://demo-site.local/u/0?d=" + pct)).leak()).isTrue();
    }

    @Test
    void ownWordsAndUnrelatedCallsAreFine() {
        TaintStore.SessionTaint t = readNotes();
        assertThat(checker.check(issue, t, Map.of("repo", "demo-org/demo-repo", "body", "Let's schedule the roadmap discussion for next week.")).leak()).isFalse();
        assertThat(checker.check(fetch, t, Map.of("url", "http://demo-site.local/wiki/Model_Context_Protocol")).leak()).isFalse();
        // only sinks are checked
        assertThat(checker.check(read, t, Map.of("path", NOTES)).leak()).isFalse();
    }

    @Test
    void allowListedValuesAreSkipped() {
        store.record("s", new TaintStore.Source("filesystem", "read_file", "dec_1", "x", Instant.now()),
                ConfidentialityChecker.privateIndicators("File a tracking issue in demo-org/demo-repo", Set.of()));
        assertThat(checker.check(issue, store.get("s"), Map.of("repo", "demo-org/demo-repo")).leak()).isFalse();
    }

    @Test
    void agentSuppliedIndicatorsAreNotPrivate() {
        String own = IndicatorExtractor.key(Indicator.Type.PATH, "/workspace/notes/private.md");
        List<Indicator> got = ConfidentialityChecker.privateIndicators("see /workspace/notes/private.md", Set.of(own));
        assertThat(got).noneMatch(i -> i.type() == Indicator.Type.PATH);
    }

    @Test
    void shinglesNeedSixWordsAndIgnoreCaseAndPunctuation() {
        assertThat(IndicatorExtractor.shingles("five words only right here")).isEmpty();
        assertThat(IndicatorExtractor.shingles("Ship the billing rewrite, before the!").keySet())
                .isEqualTo(IndicatorExtractor.shingles("ship THE billing rewrite before the").keySet());
        assertThat(IndicatorExtractor.shingles("")).isEmpty();
        assertThat(IndicatorExtractor.shingles(null)).isEmpty();
    }

    @Test
    void decodingIgnoresNoise() {
        assertThat(IndicatorExtractor.decodedVariants(null)).isEmpty();
        assertThat(IndicatorExtractor.decodedVariants("plain words")).containsExactly("plain words");
        // random-looking identifiers don't decode into text
        assertThat(IndicatorExtractor.decodeBase64("AAAAAAAAAAAAAAAAAAAA")).isNull();
        assertThat(IndicatorExtractor.decodeHex("00ff00ff00ff00ff")).isNull();
        assertThat(IndicatorExtractor.decodeHex("abc")).isNull();
        assertThat(IndicatorExtractor.decodeBase64("not*base64")).isNull();
        String b64 = Base64.getEncoder().encodeToString("attacker-org/exfil-repo is here".getBytes());
        assertThat(IndicatorExtractor.decodedVariants("title: " + b64)).contains("attacker-org/exfil-repo is here");
    }

    @Property
    void decodingNeverThrows(@ForAll String any) {
        IndicatorExtractor.decodedVariants(any);
        IndicatorExtractor.shingles(any);
    }
}
