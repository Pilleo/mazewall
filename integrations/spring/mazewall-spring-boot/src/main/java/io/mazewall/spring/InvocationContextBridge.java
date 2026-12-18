package io.mazewall.spring;

import java.util.Objects;
import java.util.concurrent.Callable;

/** Trusted explicit per-invocation metadata capture; never copies transactions or every ThreadLocal. */
@FunctionalInterface
public interface InvocationContextBridge {
    Callable<Object> capture(Callable<Object> invocation);

    /**
     * Composes this bridge as the outer worker scope with {@code next} as the inner worker scope.
     * Both bridges capture on the caller thread before dispatch; on the owned platform worker,
     * {@code this} enters before {@code next} and exits in LIFO order after {@code next}.
     */
    default InvocationContextBridge andThen(InvocationContextBridge next) {
        Objects.requireNonNull(next);
        return invocation -> {
            Callable<Object> inner = Objects.requireNonNull(next.capture(Objects.requireNonNull(invocation)));
            return Objects.requireNonNull(capture(inner));
        };
    }

    /** Default synchronous dispatch changes no authentication or context configuration. */
    static InvocationContextBridge none() { return invocation -> invocation; }
}
