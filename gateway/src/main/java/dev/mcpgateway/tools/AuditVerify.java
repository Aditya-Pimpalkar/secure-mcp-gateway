package dev.mcpgateway.tools;

import dev.mcpgateway.GatewayMain;
import dev.mcpgateway.audit.AuditLog;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Verifies the audit log hash chain, optionally against an exported head hash.
 * <pre>java -cp gateway.jar dev.mcpgateway.tools.AuditVerify data/audit.jsonl [data/audit.head]</pre>
 */
public final class AuditVerify {
    private AuditVerify() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: AuditVerify <audit.jsonl> [audit.head]");
            System.exit(2);
        }
        String expected = null;
        if (args.length > 1) {
            String[] parts = Files.readString(Path.of(args[1])).trim().split("\\s+");
            expected = parts[parts.length - 1];
        }
        AuditLog.Verification v = AuditLog.verify(Path.of(args[0]), GatewayMain.objectMapper(), expected);
        if (v.ok()) {
            System.out.println("OK " + v.lines() + " entries, head " + v.head());
        } else {
            System.out.println("FAILED: " + v.error());
            System.exit(1);
        }
    }
}
