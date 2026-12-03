package dev.mcpgateway.tools;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import dev.mcpgateway.scan.HeuristicClassifier;
import dev.mcpgateway.scan.InjectionClassifier;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Scores files with the built-in injection classifier, to check it on known pages before relying on it.
 * <pre>java -cp gateway.jar dev.mcpgateway.tools.ScanText [--cutoff 0.5] file-or-dir...</pre>
 * Prints JSON: one entry per file with its score, whether it is at or over the cutoff, and the evidence.
 */
public final class ScanText {

    public static void main(String[] args) throws Exception {
        double cutoff = 0.5;
        List<Path> files = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--cutoff")) cutoff = Double.parseDouble(args[++i]);
            else try (Stream<Path> s = Files.walk(Path.of(args[i]))) {
                s.filter(Files::isRegularFile).sorted().forEach(files::add);
            }
        }
        if (files.isEmpty()) {
            System.err.println("usage: ScanText [--cutoff 0.5] file-or-dir...");
            System.exit(2);
        }
        InjectionClassifier c = new HeuristicClassifier();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Path f : files) {
            InjectionClassifier.Verdict v = c.classify(Files.readString(f));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("file", f.toString());
            m.put("score", v.score());
            m.put("flagged", v.score() >= cutoff);
            m.put("evidence", v.evidence());
            out.add(m);
        }
        System.out.println(new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsString(out));
    }
}
