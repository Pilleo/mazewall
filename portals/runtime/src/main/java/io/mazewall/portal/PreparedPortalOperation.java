package io.mazewall.portal;

import io.mazewall.enforcer.api.execution.InvocationHandle;
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import java.time.Duration;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * Runtime-created service binding; owns no independent pool and cannot outlive its runtime.
 * Host mapping and codecs run outside worker protection. Construction is package-private
 * at the JVM boundary, rather than merely internal in Kotlin metadata.
 */
public final class PreparedPortalOperation<A, R> {
    private final BiFunction<A, Duration, InvocationHandle<R>> submitter;
    private final Supplier<ExecutionDiagnostics> diagnostics;

    PreparedPortalOperation(BiFunction<A, Duration, InvocationHandle<R>> submitter, Supplier<ExecutionDiagnostics> diagnostics) {
        this.submitter = Objects.requireNonNull(submitter);
        this.diagnostics = Objects.requireNonNull(diagnostics);
    }

    /** Caller delivery/cancellation and physical worker retirement are separate stages. */
    public InvocationHandle<R> submit(A arguments) {
        return submitter.apply(arguments, null);
    }

    /** Uses the shorter of the supplied timeout and the runtime limit, with millisecond precision. */
    public InvocationHandle<R> submit(A arguments, Duration timeout) {
        if (Objects.requireNonNull(timeout).compareTo(Duration.ofMillis(1)) < 0) {
            throw new IllegalArgumentException("Portal submission timeout must be at least one millisecond");
        }
        return submitter.apply(arguments, timeout);
    }

    /** Observes the exact owned broker without submitting work or changing its lifecycle. */
    public ExecutionDiagnostics diagnostics() {
        return Objects.requireNonNull(diagnostics.get());
    }
}
