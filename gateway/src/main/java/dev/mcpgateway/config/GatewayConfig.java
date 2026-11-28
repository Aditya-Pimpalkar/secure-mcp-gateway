package dev.mcpgateway.config;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Gateway runtime configuration (gateway.yaml). Supports ${VAR} and ${VAR:-default} substitution. */
public record GatewayConfig(
        @JsonProperty("listen") Listen listen,
        @JsonProperty("auth") Auth auth,
        @JsonProperty("policies_dir") String policiesDir,
        @JsonProperty("servers") List<Server> servers,
        @JsonProperty("audit") Audit audit,
        @JsonProperty("pins_file") String pinsFile,
        @JsonProperty("taint") TaintCfg taint,
        @JsonProperty("admin") Admin admin) {

    public record Listen(@JsonProperty("host") String host, @JsonProperty("port") int port,
                         @JsonProperty("admin_host") String adminHost, @JsonProperty("admin_port") int adminPort) {}

    public record Auth(@JsonProperty("issuer") String issuer, @JsonProperty("audience") String audience,
                       @JsonProperty("jwks_url") String jwksUrl, @JsonProperty("jwks_file") String jwksFile,
                       @JsonProperty("agent_claims") List<String> agentClaims) {
        public List<String> claims() {
            return agentClaims == null || agentClaims.isEmpty() ? List.of("azp", "client_id", "appid") : agentClaims;
        }
    }

    public enum Trust { @JsonProperty("trusted") TRUSTED, @JsonProperty("untrusted") UNTRUSTED }

    public record Server(@JsonProperty("name") String name, @JsonProperty("url") String url,
                         @JsonProperty("trust") Trust trust, @JsonProperty("headers") Map<String, String> headers,
                         @JsonProperty("timeout_seconds") Integer timeoutSeconds) {
        public boolean untrusted() { return trust != Trust.TRUSTED; }
        public int timeout() { return timeoutSeconds == null ? 60 : timeoutSeconds; }
    }

    public record Audit(@JsonProperty("file") String file, @JsonProperty("head_file") String headFile,
                        @JsonProperty("hmac_key_env") String hmacKeyEnv) {}

    public record TaintCfg(@JsonProperty("session_ttl_minutes") Integer sessionTtlMinutes,
                           @JsonProperty("store") String store,
                           @JsonProperty("redis_url") String redisUrl,
                           @JsonProperty("redis_prefix") String redisPrefix) {
        public int ttl() { return sessionTtlMinutes == null ? 60 : sessionTtlMinutes; }
        public boolean redis() { return "redis".equalsIgnoreCase(store); }
    }

    public record Admin(@JsonProperty("token_env") String tokenEnv) {}

    private static final Pattern VAR = Pattern.compile("\\$\\{([A-Z0-9_]+)(?::-([^}]*))?}");

    public static GatewayConfig load(Path file) throws IOException {
        String text = substitute(Files.readString(file, StandardCharsets.UTF_8), System.getenv());
        ObjectMapper yaml = new ObjectMapper(new YAMLFactory()).configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
        GatewayConfig c = yaml.readValue(text, GatewayConfig.class);
        c.validate();
        return c;
    }

    public static String substitute(String text, Map<String, String> env) {
        Matcher m = VAR.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String v = env.get(m.group(1));
            if (v == null || v.isEmpty()) v = m.group(2) == null ? "" : m.group(2);
            m.appendReplacement(sb, Matcher.quoteReplacement(v));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    void validate() {
        if (servers == null || servers.isEmpty()) throw new IllegalArgumentException("config: at least one server is required");
        for (Server s : servers) {
            if (s.name() == null || !s.name().matches("[A-Za-z0-9_-]+")) {
                throw new IllegalArgumentException("config: server name must match [A-Za-z0-9_-]+ (got " + s.name() + ")");
            }
            if (s.url() == null || s.url().isBlank()) throw new IllegalArgumentException("config: server " + s.name() + " needs a url");
        }
        if (auth == null || auth.issuer() == null || auth.issuer().isBlank()
                || auth.audience() == null || auth.audience().isBlank()) {
            throw new IllegalArgumentException("config: auth.issuer and auth.audience are required");
        }
        if ((auth.jwksUrl() == null || auth.jwksUrl().isBlank()) == (auth.jwksFile() == null || auth.jwksFile().isBlank())) {
            throw new IllegalArgumentException("config: set exactly one of auth.jwks_url or auth.jwks_file");
        }
        if (policiesDir == null) throw new IllegalArgumentException("config: policies_dir is required");
        if (taint != null && taint.store() != null && !taint.store().isBlank()
                && !taint.store().equalsIgnoreCase("memory") && !taint.redis()) {
            throw new IllegalArgumentException("config: taint.store must be memory or redis");
        }
        if (taint != null && taint.redis() && (taint.redisUrl() == null || taint.redisUrl().isBlank())) {
            throw new IllegalArgumentException("config: taint.redis_url is required when taint.store is redis");
        }
    }
}
