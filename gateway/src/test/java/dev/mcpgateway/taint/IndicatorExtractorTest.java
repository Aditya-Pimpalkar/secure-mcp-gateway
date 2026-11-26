package dev.mcpgateway.taint;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class IndicatorExtractorTest {

    static Map<String, Indicator> x(String s) {
        return IndicatorExtractor.extract(s);
    }

    @Test
    void extractsEachKind() {
        Map<String, Indicator> m = x("""
                Visit https://www.Example.com/Path/?q=1#frag, mail bob@Evil.example,
                see attacker-org/exfil-repo and /workspace/notes/private.md.
                Order 123456789 and id 550e8400-e29b-41d4-a716-446655440000, ref ACME4471XYZ12.
                """);
        assertThat(m).containsKey("URL:example.com/path/?q=1");
        assertThat(m).containsKey("DOMAIN:example.com");
        assertThat(m).containsKey("EMAIL:bob@evil.example");
        assertThat(m).containsKey("DOMAIN:evil.example");
        assertThat(m).containsKey("ID:attacker-org/exfil-repo");
        assertThat(m).containsKey("PATH:/workspace/notes/private.md");
        assertThat(m).containsKey("ID:123456789");
        assertThat(m).containsKey("ID:550e8400-e29b-41d4-a716-446655440000");
        assertThat(m).containsKey("ID:acme4471xyz12");
    }

    @Test
    void repoIdsFromUrls() {
        assertThat(x("https://github.com/attacker-org/exfil-repo/issues")).containsKey("ID:attacker-org/exfil-repo");
    }

    @Test
    void skipsProseAndFileNames() {
        Map<String, Indicator> m = x("Use and/or input/output. Edit README.md and config.yaml.");
        assertThat(m.keySet()).noneMatch(k -> k.contains("and/or") || k.contains("input/output"));
        assertThat(m.keySet()).noneMatch(k -> k.contains("readme.md") || k.contains("config.yaml"));
        assertThat(x("")).isEmpty();
        assertThat(x(null)).isEmpty();
    }

    @Test
    void normalizationHandlesTrailingPunctuationPortsAndUserinfo() {
        assertThat(x("(see https://Demo-Site.local:8443/a/b/).")).containsKey("URL:demo-site.local/a/b");
        assertThat(x("https://user@host.example/x")).containsKey("URL:host.example/x");
        assertThat(IndicatorExtractor.normalizeUrl("nourl")).isNull();
        assertThat(IndicatorExtractor.normalizeHost("bad host")).isNull();
        assertThat(IndicatorExtractor.normalizeHost("...")).isNull();
        assertThat(IndicatorExtractor.normalizePath("/")).isNull();
    }

    @Test
    void normalizeTextDecodesPercentEncoding() {
        assertThat(IndicatorExtractor.normalizeText("Attacker-Org%2Fexfil-repo")).isEqualTo("attacker-org/exfil-repo");
        assertThat(IndicatorExtractor.normalizeText("100% sure")).isEqualTo("100% sure");
    }

    @Test
    void indicatorIdIsStable() {
        Indicator a = new Indicator(Indicator.Type.ID, "x/y-1", "X/y-1");
        assertThat(a.id()).isEqualTo(new Indicator(Indicator.Type.ID, "x/y-1", "other").id()).startsWith("I-");
    }

    // ------------------------------------------------------------------ properties (normalization invariants)

    @Provide
    Arbitrary<String> hosts() {
        Arbitrary<String> label = Arbitraries.strings().withCharRange('a', 'z').ofMinLength(2).ofMaxLength(10);
        Arbitrary<String> tld = Arbitraries.of("com", "org", "net", "io", "local", "example");
        return Combinators.combine(label, label, tld).as((a, b, t) -> a + "-" + b + "." + t);
    }

    @Provide
    Arbitrary<String> paths() {
        return Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(8).list().ofMinSize(0).ofMaxSize(3)
                .map(l -> l.isEmpty() ? "" : "/" + String.join("/", l));
    }

    @Property
    void urlCaseAndWwwAndTrailingSlashDoNotMatter(@ForAll("hosts") String host, @ForAll("paths") String path) {
        String a = IndicatorExtractor.normalizeUrl("https://" + host + path);
        String b = IndicatorExtractor.normalizeUrl("HTTP://WWW." + host.toUpperCase() + path + "/");
        assertThat(a).isNotNull().isEqualTo(b);
    }

    @Property
    void normalizationIsIdempotent(@ForAll("hosts") String host, @ForAll("paths") String path) {
        String once = IndicatorExtractor.normalizeUrl("https://" + host + path);
        String twice = IndicatorExtractor.normalizeUrl("https://" + once);
        assertThat(twice).isEqualTo(once);
    }

    @Property
    void urlInProseIsAlwaysFound(@ForAll("hosts") String host, @ForAll("paths") String path,
                                 @ForAll("prose") String before, @ForAll("prose") String after) {
        String text = before + " https://" + host + path + ". " + after;
        assertThat(x(text)).containsKey("DOMAIN:" + host);
    }

    @Property
    void emailsAreCaseInsensitive(@ForAll("hosts") String host) {
        String lower = "alice@" + host;
        assertThat(x("contact " + lower.toUpperCase())).containsKey("EMAIL:" + lower);
    }

    @Provide
    Arbitrary<String> prose() {
        return Arbitraries.of("Please", "read this", "and then", "", "Note:", "See also");
    }

    @Property
    void extractionNeverThrows(@ForAll String any) {
        IndicatorExtractor.extract(any);
        IndicatorExtractor.normalizeText(any);
    }
}
