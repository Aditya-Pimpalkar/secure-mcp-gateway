package dev.mcpgateway.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** JSON-RPC 2.0 message helpers. */
final class Jsonrpc {
    private Jsonrpc() {}

    static ObjectNode result(ObjectMapper json, JsonNode id, JsonNode result) {
        ObjectNode n = json.createObjectNode();
        n.put("jsonrpc", "2.0");
        n.set("id", id);
        n.set("result", result);
        return n;
    }

    static ObjectNode error(ObjectMapper json, JsonNode id, int code, String message) {
        ObjectNode n = json.createObjectNode();
        n.put("jsonrpc", "2.0");
        n.set("id", id);
        ObjectNode e = n.putObject("error");
        e.put("code", code);
        e.put("message", message);
        return n;
    }

    /** A tool result with isError=true, so the agent (and its model) can read why the call failed. */
    static ObjectNode toolError(ObjectMapper json, JsonNode id, String message, String decisionId) {
        ObjectNode result = json.createObjectNode();
        ObjectNode text = result.putArray("content").addObject();
        text.put("type", "text");
        text.put("text", message);
        result.put("isError", true);
        result.putObject("_meta").put("gateway/decisionId", decisionId);
        return result(json, id, result);
    }

    /** Re-addresses an upstream response to the client's request id. */
    static ObjectNode passthrough(ObjectMapper json, JsonNode clientId, JsonNode upstream) {
        ObjectNode n = upstream.deepCopy();
        n.set("id", clientId);
        return n;
    }
}
