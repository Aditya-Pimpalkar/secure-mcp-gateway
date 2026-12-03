package dev.mcpgateway.policy;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * A validated, immutable per-agent policy. Deny by default: anything not listed is refused.
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public record Policy(
        @JsonProperty("agent") String agent,
        @JsonProperty("tools") List<ToolRule> tools,
        @JsonProperty("egress") Egress egress,
        @JsonProperty("rate_limit") RateLimit rateLimit,
        @JsonProperty("taint") Taint taint,
        @JsonProperty("approval") Approval approval,
        @JsonProperty("mode") Mode mode,
        @JsonProperty("refusals") Refusals refusals,
        @JsonProperty("outputs") Outputs outputs,
        @JsonProperty("resources") List<ResourceRule> resources,
        @JsonProperty("prompts") List<PromptRule> prompts,
        // Filled in by the loader, not the file:
        @JsonProperty("version") String version,
        @JsonProperty("source") String source) {

    public Policy {
        tools = tools == null ? List.of() : List.copyOf(tools);
        egress = egress == null ? new Egress(List.of()) : egress;
        taint = taint == null ? new Taint(TaintTier.T1, List.of(), List.of()) : taint;
        approval = approval == null ? new Approval(60) : approval;
        mode = mode == null ? Mode.ENFORCE : mode;
        refusals = refusals == null ? Refusals.HELPFUL : refusals;
        outputs = outputs == null ? new Outputs(null, null) : outputs;
        resources = resources == null ? List.of() : List.copyOf(resources);
        prompts = prompts == null ? List.of() : List.copyOf(prompts);
    }

    /** True if this policy only logs what it would block (FR-21). */
    public boolean shadow() { return mode == Mode.SHADOW; }

    public Optional<ToolRule> tool(String qualifiedName) {
        return tools.stream().filter(t -> t.name().equals(qualifiedName)).findFirst();
    }

    public Policy withVersion(String version, String source) {
        return new Policy(agent, tools, egress, rateLimit, taint, approval, mode, refusals, outputs, resources, prompts, version, source);
    }

    public enum TaintTier { T1, T2, T3 }

    /**
     * Resources the agent may list and read from one server (FR-23). {@code uri_prefix} limits which URIs (none: any
     * URI of that server). {@code confidential}: what these resources contain is private (like confidential_sources).
     */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record ResourceRule(@JsonProperty("server") String server, @JsonProperty("uri_prefix") String uriPrefix,
                               @JsonProperty("confidential") Boolean confidential) {
        public boolean isConfidential() { return Boolean.TRUE.equals(confidential); }

        public boolean covers(String server, String uri) {
            return this.server.equals(server) && (uriPrefix == null || (uri != null && uri.startsWith(uriPrefix)));
        }
    }

    /** A prompt the agent may list and get, named {@code <server>.<prompt>} like tools. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record PromptRule(@JsonProperty("name") String name) {
        public String server() {
            int dot = name.indexOf('.');
            return dot < 0 ? name : name.substring(0, dot);
        }
    }

    /** enforce: block as configured. shadow: decide and log, but forward everything (try a policy on real traffic). */
    public enum Mode {
        @JsonProperty("enforce") ENFORCE,
        @JsonProperty("shadow") SHADOW
    }

    /** helpful: a refusal tells the agent what is allowed instead (FR-22). minimal: rule id and reason only. */
    public enum Refusals {
        @JsonProperty("helpful") HELPFUL,
        @JsonProperty("minimal") MINIMAL
    }

    /**
     * What to do with tool outputs (FR-16). {@code secrets}: credentials found in any output; {@code injection}:
     * untrusted output that the gateway's injection classifier scores as an instruction to the agent.
     */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Outputs(@JsonProperty("secrets") OnOutput secrets, @JsonProperty("injection") OnOutput injection) {
        public Outputs {
            secrets = secrets == null ? OnOutput.FLAG : secrets;
            injection = injection == null ? OnOutput.FLAG : injection;
        }
    }

    /**
     * off: do nothing. flag: pass the output through and record it (a secret also becomes private data, so it cannot
     * leave through a sink). redact: replace the match before the agent sees it. block: withhold the whole output.
     */
    public enum OnOutput {
        OFF, FLAG, REDACT, BLOCK;

        /** YAML reads an unquoted {@code off} as false, so false means off too. */
        @com.fasterxml.jackson.annotation.JsonCreator
        public static OnOutput of(Object v) {
            String s = String.valueOf(v).toLowerCase(java.util.Locale.ROOT);
            return switch (s) {
                case "off", "false" -> OFF;
                case "flag" -> FLAG;
                case "redact" -> REDACT;
                case "block" -> BLOCK;
                default -> throw new IllegalArgumentException("unknown output action: " + v);
            };
        }

        @com.fasterxml.jackson.annotation.JsonValue
        public String yaml() { return name().toLowerCase(java.util.Locale.ROOT); }
    }

    public enum OnTaint {
        @JsonProperty("block") BLOCK,
        @JsonProperty("require_approval") REQUIRE_APPROVAL,
        /** Allow, but mark the decision as tainted in the audit log and feed. */
        @JsonProperty("flag") FLAG
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record ToolRule(
            @JsonProperty("name") String name,
            @JsonProperty("allow") Boolean allow,
            @JsonProperty("sensitive") Boolean sensitive,
            @JsonProperty("args") Map<String, ArgConstraint> args,
            @JsonProperty("allow_other_args") Boolean allowOtherArgs,
            @JsonProperty("on_taint") OnTaint onTaint,
            @JsonProperty("require_approval") Boolean requireApproval,
            @JsonProperty("sink") Boolean sink,
            @JsonProperty("on_leak") OnTaint onLeak,
            @JsonProperty("untrusted_fields") List<String> untrustedFields) {

        public ToolRule {
            args = args == null ? Map.of() : Map.copyOf(args);
            untrustedFields = untrustedFields == null ? List.of() : List.copyOf(untrustedFields);
        }

        /** Backwards-compatible constructor: the whole output of an untrusted tool counts as untrusted. */
        public ToolRule(String name, Boolean allow, Boolean sensitive, Map<String, ArgConstraint> args,
                        Boolean allowOtherArgs, OnTaint onTaint, Boolean requireApproval, Boolean sink, OnTaint onLeak) {
            this(name, allow, sensitive, args, allowOtherArgs, onTaint, requireApproval, sink, onLeak, null);
        }

        public boolean allowed() { return allow == null || allow; }
        public boolean isSensitive() { return Boolean.TRUE.equals(sensitive); }
        public boolean otherArgsAllowed() { return Boolean.TRUE.equals(allowOtherArgs); }
        public boolean alwaysRequiresApproval() { return Boolean.TRUE.equals(requireApproval); }

        /** A tool that sends data out of the system (a URL fetch, a public issue). Private content may not reach it. */
        public boolean isSink() { return Boolean.TRUE.equals(sink); }

        public OnTaint effectiveOnLeak() { return onLeak == null ? OnTaint.BLOCK : onLeak; }

        /** Sensitive tools default to block when tainted; non-sensitive tools are flagged but allowed. */
        public OnTaint effectiveOnTaint() {
            if (onTaint != null) return onTaint;
            return isSensitive() ? OnTaint.BLOCK : OnTaint.FLAG;
        }

        public String server() {
            int dot = name.indexOf('.');
            return dot < 0 ? name : name.substring(0, dot);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record ArgConstraint(
            @JsonProperty("type") ArgType type,
            @JsonProperty("allowlist") List<String> allowlist,
            @JsonProperty("pattern") String pattern,
            @JsonProperty("max_length") Integer maxLength,
            @JsonProperty("prefix") String prefix,
            @JsonProperty("required") Boolean required,
            @JsonProperty("min") Double min,
            @JsonProperty("max") Double max) {

        public boolean isRequired() { return Boolean.TRUE.equals(required); }
    }

    public enum ArgType {
        @JsonProperty("string") STRING,
        @JsonProperty("url") URL,
        @JsonProperty("host") HOST,
        @JsonProperty("number") NUMBER,
        @JsonProperty("integer") INTEGER,
        @JsonProperty("boolean") BOOLEAN,
        @JsonProperty("path") PATH
    }

    public record Egress(@JsonProperty("domains") List<String> domains) {
        public Egress {
            domains = domains == null ? List.of() : List.copyOf(domains);
        }
    }

    public record RateLimit(@JsonProperty("calls_per_minute") int callsPerMinute) {}

    public record Taint(
            @JsonProperty("tier") TaintTier tier,
            @JsonProperty("untrusted_servers") List<String> untrustedServers,
            @JsonProperty("confidential_sources") List<String> confidentialSources) {
        public Taint {
            tier = tier == null ? TaintTier.T1 : tier;
            untrustedServers = untrustedServers == null ? List.of() : List.copyOf(untrustedServers);
            confidentialSources = confidentialSources == null ? List.of() : List.copyOf(confidentialSources);
        }

        public Set<String> untrustedSet() { return Set.copyOf(untrustedServers); }

        /** True if output of this tool is private: listed as "server" or as "server.tool". */
        public boolean isConfidential(String server, String qualifiedTool) {
            return confidentialSources.contains(server) || confidentialSources.contains(qualifiedTool);
        }
    }

    public record Approval(@JsonProperty("timeout_seconds") int timeoutSeconds) {
        public Approval {
            if (timeoutSeconds <= 0) timeoutSeconds = 60;
        }
    }
}
