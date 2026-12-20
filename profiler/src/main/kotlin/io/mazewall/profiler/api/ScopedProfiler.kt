@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.profiler.internal.scoped.ScopedBehaviorRunner
import org.jetbrains.annotations.ApiStatus
import java.util.concurrent.Callable

/**
 * Entry point for low-overhead, multi-window Layer 1 (`TCP_INFO` byte conservation) OS-boundary
 * verification in tests and CI.
 *
 * Works under container `RuntimeDefault` seccomp without `-javaagent`, `seccomp(2)`, or `ptrace(2)`.
 * Observations are JVM-wide across `/proc/self/fd`; serialize concurrent tests with a lock
 * (for example, JUnit `@ResourceLock`).
 */
@MazewallExperimental
@ApiStatus.Experimental
public object ScopedProfiler {
    /**
     * Probes whether Layer 1 scoped profiling is supported for [options] on this host without throwing.
     * Verifies Linux, readable `/proc/self/fd`, live `SO_COOKIE` + `TCP_INFO` prefix support, and
     * `jdk.jfr` availability when JFR-dependent options are enabled.
     */
    @JvmStatic
    @JvmOverloads
    public fun isSupported(options: ScopeOptions = ScopeOptions.defaults()): Boolean = ScopedBehaviorRunner.isSupported(options)

    /** Opens a named scoped measurement window. Always close via [ScopeHandle.end] or [ScopeHandle.abort] / try-with-resources. */
    @JvmStatic
    @JvmOverloads
    public fun beginScope(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
    ): ScopeHandle = ScopedBehaviorRunner.beginScope(name, options)

    /**
     * Captures a [ScopedBillOfBehavior] for [block]; aborts the scope if [block] throws.
     *
     * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve the primary workload failure and fold any abort
     * error via CleanupFailures.merge so cleanup never masks the original exception or Error.
     */
    @Suppress("TooGenericExceptionCaught")
    @JvmStatic
    @JvmOverloads
    public fun captureScope(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
        block: ThrowingRunnable,
    ): ScopedBillOfBehavior {
        val handle = beginScope(name, options)
        try {
            block.run()
        } catch (blockFailure: Throwable) {
            throw abortAndMerge(handle, blockFailure)
        }
        return handle.end()
    }

    /**
     * Value-returning counterpart to [captureScope] using JDK [Callable].
     *
     * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve the primary workload failure and fold any abort
     * error via CleanupFailures.merge so cleanup never masks the original exception or Error.
     */
    @Suppress("TooGenericExceptionCaught")
    @JvmStatic
    @JvmOverloads
    public fun <T> captureScopeValue(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
        block: Callable<T>,
    ): ScopedCaptureResult<T> {
        val handle = beginScope(name, options)
        val value = try {
            block.call()
        } catch (blockFailure: Throwable) {
            throw abortAndMerge(handle, blockFailure)
        }
        return ScopedCaptureResult(value, handle.end())
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Merge abort failures into the primary Throwable via CleanupFailures.merge.
    @Suppress("TooGenericExceptionCaught")
    private fun abortAndMerge(
        handle: ScopeHandle,
        primary: Throwable,
    ): Throwable =
        try {
            handle.abort()
            primary
        } catch (abortFailure: Throwable) {
            CleanupFailures.merge(primary, abortFailure)
        }
}
