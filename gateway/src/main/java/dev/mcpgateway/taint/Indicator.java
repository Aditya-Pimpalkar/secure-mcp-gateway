package dev.mcpgateway.taint;

/**
 * A normalized fragment of untrusted content that, if it shows up in a later tool argument,
 * suggests the argument came from that content.
 *
 * @param type  kind of indicator
 * @param value normalized value; equality on this is what matching uses
 * @param raw   the text as it appeared, for display
 */
public record Indicator(Type type, String value, String raw) {
    /** CONTENT is a fingerprint of a run of words copied from a private source (see IndicatorExtractor.shingles). */
    public enum Type { URL, EMAIL, DOMAIN, PATH, ID, CONTENT }

    /** Stable short ID shown in the UI to tie a source excerpt to a blocked argument. */
    public String id() {
        return type.name().charAt(0) + "-" + Integer.toHexString(value.hashCode() & 0xfffff);
    }
}
