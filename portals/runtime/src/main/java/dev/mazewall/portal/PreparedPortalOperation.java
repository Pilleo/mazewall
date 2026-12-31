package dev.mazewall.portal;

import dev.mazewall.enforcer.api.execution.InvocationHandle;
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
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

    /** Executes the operation synchronously using the configured runtime call timeout. */
    public R call(A arguments) {
        return awaitHandle(submit(arguments));
    }

    /** Executes the operation synchronously using the shorter of [timeout] and the runtime limit. */
    public R call(A arguments, Duration timeout) {
        return awaitHandle(submit(arguments, timeout));
    }

    private R awaitHandle(InvocationHandle<R> handle) {
        try {
            return handle.result().toCompletableFuture().get();
        } catch (InterruptedException interrupted) {
            handle.requestCancellation();
            Thread.currentThread().interrupt();
            throw new PortalCallException(
                "interrupted while awaiting portal operation result",
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
                interrupted
            );
        } catch (ExecutionException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new PortalCallException(
                "portal operation failed",
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
                cause != null ? cause : failed
            );
        }
    }

    /** Observes the exact owned broker without submitting work or changing its lifecycle. */
    public ExecutionDiagnostics diagnostics() {
        return Objects.requireNonNull(diagnostics.get());
    }
}
