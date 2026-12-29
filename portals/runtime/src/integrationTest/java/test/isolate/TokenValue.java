package test.isolate;

import java.util.Objects;

public final class TokenValue {
    private final String label;
    private final int sequence;

    private TokenValue(String label, int sequence) {
        this.label = Objects.requireNonNull(label, "label");
        this.sequence = sequence;
    }

    public static TokenValue of(String label, int sequence) {
        return new TokenValue(label, sequence);
    }

    public String label() {
        return label;
    }

    public int sequence() {
        return sequence;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof TokenValue that
                && sequence == that.sequence
                && label.equals(that.label);
    }

    @Override
    public int hashCode() {
        return Objects.hash(label, sequence);
    }

    @Override
    public String toString() {
        return "TokenValue(" + label + "#" + sequence + ")";
    }
}
