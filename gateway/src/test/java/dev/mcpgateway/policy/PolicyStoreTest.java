package dev.mcpgateway.policy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyStoreTest {

    @TempDir
    Path dir;

    @Test
    void emptyDirectoryFailsClosed() {
        PolicyStore store = new PolicyStore(dir);
        assertThat(store.reload()).isFalse();
        assertThat(store.snapshot().policies()).isEmpty();
        assertThat(store.forAgent("anyone")).isEmpty();
        assertThat(store.snapshot().lastErrors()).anyMatch(e -> e.contains("no policy files"));
    }

    @Test
    void invalidReloadKeepsPreviousPolicy() throws Exception {
        Files.writeString(dir.resolve("a.yaml"), "agent: a\ntools:\n  - name: s.t\n");
        PolicyStore store = new PolicyStore(dir);
        assertThat(store.reload()).isTrue();
        String v1 = store.forAgent("a").orElseThrow().version();

        Files.writeString(dir.resolve("a.yaml"), "agent: a\ntools:\n  - name: broken\n");
        assertThat(store.reload()).isFalse();
        assertThat(store.forAgent("a").orElseThrow().version()).isEqualTo(v1);
        assertThat(store.snapshot().lastErrors()).isNotEmpty();

        Files.writeString(dir.resolve("a.yaml"), "agent: a\ntools:\n  - name: s.t\n  - name: s.u\n");
        assertThat(store.reload()).isTrue();
        assertThat(store.forAgent("a").orElseThrow().version()).isNotEqualTo(v1);
        assertThat(store.snapshot().lastErrors()).isEmpty();
    }

    @Test
    void duplicateAgentsAcrossFilesAreRejected() throws Exception {
        Files.writeString(dir.resolve("a.yaml"), "agent: a\ntools: []\n");
        Files.writeString(dir.resolve("b.yml"), "agent: a\ntools: []\n");
        Files.writeString(dir.resolve("ignored.txt"), "not a policy");
        PolicyStore store = new PolicyStore(dir);
        assertThat(store.reload()).isFalse();
        assertThat(store.snapshot().lastErrors()).anyMatch(e -> e.contains("duplicate policy"));
    }

    @Test
    void watcherPicksUpChanges() throws Exception {
        Files.writeString(dir.resolve("a.yaml"), "agent: a\ntools: []\n");
        try (PolicyStore store = new PolicyStore(dir)) {
            store.reload();
            store.watch();
            Files.writeString(dir.resolve("b.yaml"), "agent: b\ntools: []\n");
            for (int i = 0; i < 100 && store.forAgent("b").isEmpty(); i++) Thread.sleep(100);
            assertThat(store.forAgent("b")).isPresent();
        }
    }

    @Test
    void inMemoryStore() {
        PolicyStore s = PolicyStore.of(Map.of());
        assertThat(s.forAgent("x")).isEmpty();
    }
}
