package dev.mcpgateway.telemetry;

import dev.mcpgateway.audit.DecisionRecord;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.DoubleHistogram;
import io.opentelemetry.api.metrics.LongCounter;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.sdk.autoconfigure.AutoConfiguredOpenTelemetrySdk;

/**
 * OpenTelemetry traces and metrics for every decision (FR-13). Uses GenAI semantic convention names where they
 * exist (gen_ai.operation.name, gen_ai.tool.name, gen_ai.agent.id) and a gateway.* namespace elsewhere.
 * Exporting is off unless OTEL_EXPORTER_OTLP_ENDPOINT (or other OTEL_* settings) are provided.
 */
public final class Telemetry {
    static final AttributeKey<String> OPERATION = AttributeKey.stringKey("gen_ai.operation.name");
    static final AttributeKey<String> TOOL = AttributeKey.stringKey("gen_ai.tool.name");
    static final AttributeKey<String> AGENT = AttributeKey.stringKey("gen_ai.agent.id");
    static final AttributeKey<String> SESSION = AttributeKey.stringKey("gen_ai.conversation.id");
    static final AttributeKey<String> DECISION = AttributeKey.stringKey("gateway.decision");
    static final AttributeKey<String> RULE = AttributeKey.stringKey("gateway.rule_id");
    static final AttributeKey<String> POLICY_VERSION = AttributeKey.stringKey("gateway.policy.version");
    static final AttributeKey<String> SERVER = AttributeKey.stringKey("gateway.mcp.server");
    static final AttributeKey<Long> TAINT_MATCHES = AttributeKey.longKey("gateway.taint.matches");

    private final Tracer tracer;
    private final LongCounter decisions;
    private final DoubleHistogram overhead;

    public Telemetry(OpenTelemetry otel) {
        this.tracer = otel.getTracer("secure-mcp-gateway");
        Meter meter = otel.getMeter("secure-mcp-gateway");
        this.decisions = meter.counterBuilder("gateway.decisions").setDescription("Tool-call decisions").build();
        this.overhead = meter.histogramBuilder("gateway.overhead.duration").setUnit("ms")
                .setDescription("Latency added by the gateway, excluding upstream and approval wait").build();
    }

    public static Telemetry fromEnvironment() {
        boolean configured = System.getenv().entrySet().stream()
                .anyMatch(e -> e.getKey().startsWith("OTEL_EXPORTER_OTLP") && !e.getValue().isBlank());
        if (!configured) {
            System.setProperty("otel.traces.exporter", System.getProperty("otel.traces.exporter", "none"));
            System.setProperty("otel.metrics.exporter", System.getProperty("otel.metrics.exporter", "none"));
            System.setProperty("otel.logs.exporter", System.getProperty("otel.logs.exporter", "none"));
        }
        System.setProperty("otel.service.name", System.getProperty("otel.service.name", "secure-mcp-gateway"));
        return new Telemetry(AutoConfiguredOpenTelemetrySdk.builder().build().getOpenTelemetrySdk());
    }

    public static Telemetry noop() {
        return new Telemetry(OpenTelemetry.noop());
    }

    public Span startToolCall(String agent, String tool, String sessionId) {
        return tracer.spanBuilder("execute_tool " + tool).setSpanKind(SpanKind.SERVER)
                .setAttribute(OPERATION, "execute_tool")
                .setAttribute(TOOL, tool)
                .setAttribute(AGENT, agent == null ? "unknown" : agent)
                .setAttribute(SESSION, sessionId == null ? "" : sessionId)
                .startSpan();
    }

    public void finish(Span span, DecisionRecord r) {
        span.setAttribute(DECISION, r.decision().name().toLowerCase());
        if (r.ruleId() != null) span.setAttribute(RULE, r.ruleId());
        if (r.policyVersion() != null) span.setAttribute(POLICY_VERSION, r.policyVersion());
        if (r.server() != null) span.setAttribute(SERVER, r.server());
        span.setAttribute(TAINT_MATCHES, r.taint() == null ? 0L : r.taint().size());
        if (r.decision() == DecisionRecord.Decision.BLOCKED || r.decision() == DecisionRecord.Decision.REJECTED) {
            span.setStatus(StatusCode.ERROR, r.ruleId() == null ? "blocked" : r.ruleId());
        }
        span.end();
        Attributes attrs = Attributes.of(DECISION, r.decision().name().toLowerCase(), AGENT,
                r.agent() == null ? "unknown" : r.agent(), TOOL, r.tool() == null ? "" : r.tool());
        decisions.add(1, attrs);
        if (r.gatewayMs() != null) overhead.record(r.gatewayMs(), Attributes.of(DECISION, r.decision().name().toLowerCase()));
    }
}
