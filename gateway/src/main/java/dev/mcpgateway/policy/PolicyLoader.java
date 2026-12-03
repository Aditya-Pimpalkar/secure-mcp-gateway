package dev.mcpgateway.policy;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialects;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Stream;

/** Loads and validates policy YAML files. Validation is all-or-nothing. */
public final class PolicyLoader {

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
    private static final Schema SCHEMA = loadSchema();

    private static Schema loadSchema() {
        try (InputStream in = PolicyLoader.class.getResourceAsStream("/policy.schema.json")) {
            if (in == null) throw new IllegalStateException("policy.schema.json missing from classpath");
            JsonNode schema = new ObjectMapper().readTree(in);
            return SchemaRegistry.withDefaultDialect(Dialects.getDraft202012()).getSchema(schema);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private PolicyLoader() {}

    /** Loads every *.yaml / *.yml file in a directory. Throws if any file is invalid. */
    public static Map<String, Policy> loadDirectory(Path dir) throws PolicyValidationException {
        List<Path> files;
        try (Stream<Path> s = Files.list(dir)) {
            files = s.filter(p -> {
                String n = p.getFileName().toString();
                return n.endsWith(".yaml") || n.endsWith(".yml");
            }).sorted().toList();
        } catch (IOException e) {
            throw new PolicyValidationException(List.of("cannot read policy directory " + dir + ": " + e.getMessage()));
        }
        if (files.isEmpty()) {
            throw new PolicyValidationException(List.of("no policy files found in " + dir));
        }
        Map<String, Policy> out = new LinkedHashMap<>();
        List<String> errors = new ArrayList<>();
        for (Path f : files) {
            try {
                String text = Files.readString(f, StandardCharsets.UTF_8);
                Policy p = parse(text, dir.relativize(f).toString());
                if (out.containsKey(p.agent())) {
                    errors.add(f.getFileName() + ": duplicate policy for agent '" + p.agent() + "'");
                } else {
                    out.put(p.agent(), p);
                }
            } catch (PolicyValidationException e) {
                e.errors().forEach(msg -> errors.add(f.getFileName() + ": " + msg));
            } catch (IOException e) {
                errors.add(f.getFileName() + ": " + e.getMessage());
            }
        }
        if (!errors.isEmpty()) throw new PolicyValidationException(errors);
        return Map.copyOf(out);
    }

    /** Parses one policy document. {@code source} is recorded for audit (for example the file path). */
    public static Policy parse(String yaml, String source) throws PolicyValidationException {
        JsonNode node;
        try {
            node = YAML.readTree(yaml);
        } catch (IOException e) {
            throw new PolicyValidationException(List.of("invalid YAML: " + firstLine(e.getMessage())));
        }
        if (node == null || !node.isObject()) {
            throw new PolicyValidationException(List.of("policy must be a YAML mapping"));
        }
        List<Error> schemaErrors = SCHEMA.validate(node);
        if (!schemaErrors.isEmpty()) {
            throw new PolicyValidationException(schemaErrors.stream().map(Error::toString).sorted().toList());
        }
        Policy policy;
        try {
            policy = YAML.treeToValue(node, Policy.class);
        } catch (IOException e) {
            throw new PolicyValidationException(List.of("cannot map policy: " + firstLine(e.getMessage())));
        }
        List<String> errors = semanticErrors(policy);
        if (!errors.isEmpty()) throw new PolicyValidationException(errors);
        return policy.withVersion(versionOf(yaml), source);
    }

    static List<String> semanticErrors(Policy p) {
        List<String> errors = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Policy.ToolRule t : p.tools()) {
            if (!seen.add(t.name())) errors.add("tool '" + t.name() + "' listed twice");
            for (Map.Entry<String, Policy.ArgConstraint> a : t.args().entrySet()) {
                Policy.ArgConstraint c = a.getValue();
                String where = "tool '" + t.name() + "' arg '" + a.getKey() + "'";
                if (c.pattern() != null) {
                    try {
                        Pattern.compile(c.pattern());
                    } catch (PatternSyntaxException e) {
                        errors.add(where + ": invalid pattern: " + e.getDescription());
                    }
                }
                if (c.min() != null && c.max() != null && c.min() > c.max()) {
                    errors.add(where + ": min is greater than max");
                }
                boolean urlish = c.type() == Policy.ArgType.URL || c.type() == Policy.ArgType.HOST;
                if (urlish && p.egress().domains().isEmpty()) {
                    errors.add(where + ": type " + c.type().name().toLowerCase() + " needs egress.domains (deny by default)");
                }
                if (c.type() == Policy.ArgType.PATH && c.prefix() != null && !c.prefix().startsWith("/")) {
                    errors.add(where + ": path prefix must be absolute");
                }
            }
        }
        Set<String> prompts = new HashSet<>();
        for (Policy.PromptRule r : p.prompts()) if (!prompts.add(r.name())) errors.add("prompt '" + r.name() + "' listed twice");
        for (Policy.ResourceRule r : p.resources()) {
            if (r.uriPrefix() != null && r.uriPrefix().contains("..")) {
                errors.add("resources for server '" + r.server() + "': uri_prefix may not contain '..'");
            }
        }
        return errors;
    }

    private static String firstLine(String s) {
        if (s == null) return "unknown error";
        int nl = s.indexOf('\n');
        return nl < 0 ? s : s.substring(0, nl);
    }

    static String versionOf(String text) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(d).substring(0, 12);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
