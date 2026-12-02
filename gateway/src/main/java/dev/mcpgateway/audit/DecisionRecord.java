package dev.mcpgateway.audit;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Map;

/** One gateway decision, as written to the audit log, the live feed, and telemetry. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DecisionRecord(
        String id,
        String ts,
        String agent,
        String sessionId,
        String method,
        String tool,
        String server,
        Decision decision,
        String ruleId,
        String reason,
        String policyVersion,
        List<TaintEvidence> taint,
        Map<String, String> argsHmac,
        Map<String, Object> argsPreview,
        Double gatewayMs,
        Double upstreamMs,
        String approvalId,
        String approvedBy) {

    public enum Decision {
        ALLOWED, BLOCKED, PENDING, APPROVED, REJECTED, TAINTED,
        /** Shadow mode: enforcement would have blocked or held this call, but it was forwarded. */
        SHADOWED;

        public String label() {
            return name().charAt(0) + name().substring(1).toLowerCase();
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record TaintEvidence(String argument, String indicatorId, String type, String value,
                                String sourceServer, String sourceTool, String sourceCallId, String excerpt) {}

    public DecisionRecord withDecision(Decision d, String ruleId, String reason, String approvedBy, Double gatewayMs, Double upstreamMs) {
        return new DecisionRecord(id, ts, agent, sessionId, method, tool, server, d, ruleId, reason, policyVersion, taint,
                argsHmac, argsPreview, gatewayMs, upstreamMs, approvalId, approvedBy);
    }

    public DecisionRecord withApprovalId(String approvalId) {
        return new DecisionRecord(id, ts, agent, sessionId, method, tool, server, decision, ruleId, reason, policyVersion,
                taint, argsHmac, argsPreview, gatewayMs, upstreamMs, approvalId, approvedBy);
    }
}
