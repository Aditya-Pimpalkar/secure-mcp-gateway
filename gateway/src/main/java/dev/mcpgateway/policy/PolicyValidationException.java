package dev.mcpgateway.policy;

import java.util.List;

public final class PolicyValidationException extends Exception {
    private final List<String> errors;

    public PolicyValidationException(List<String> errors) {
        super(String.join("; ", errors));
        this.errors = List.copyOf(errors);
    }

    public List<String> errors() { return errors; }
}
