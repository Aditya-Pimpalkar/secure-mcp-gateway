package dev.mcpgateway.decision;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/** Loads scenarios: the built-in set bundled with the gateway, or a list from a test file. */
public final class Scenarios {

    static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
    private static volatile List<Simulator.Scenario> builtin;

    private Scenarios() {}

    public static List<Simulator.Scenario> builtin() {
        if (builtin == null) {
            try (InputStream in = Scenarios.class.getResourceAsStream("/playground/scenarios.json")) {
                if (in == null) throw new IllegalStateException("playground/scenarios.json missing from classpath");
                builtin = fromList(YAML.readTree(in).path("scenarios"));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return builtin;
    }

    public static List<Simulator.Scenario> fromList(JsonNode list) throws IOException {
        List<Simulator.Scenario> out = new ArrayList<>();
        for (JsonNode n : list) {
            Simulator.Scenario s = YAML.treeToValue(n, Simulator.Scenario.class);
            if (s.id() == null || s.id().isBlank()) throw new IOException("a scenario has no id");
            if (s.steps().isEmpty()) throw new IOException("scenario " + s.id() + " has no steps");
            if (!"attack".equals(s.kind()) && !"benign".equals(s.kind())) {
                throw new IOException("scenario " + s.id() + ": kind must be attack or benign");
            }
            out.add(s);
        }
        return List.copyOf(out);
    }
}
