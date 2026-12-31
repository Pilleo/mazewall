@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.function.ThrowingRunnable
import dev.mazewall.testing.internal.scoped.ScopedBehaviorRunner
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
    public fun begin(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
    ): ScopeHandle = ScopedBehaviorRunner.beginScope(name, options)

    /** Captures a [ScopedBillOfBehavior] for [block]; aborts the scope if [block] throws. */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun capture(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
        block: ThrowingRunnable,
    ): ScopedBillOfBehavior {
        val handle = begin(name, options)
        ResourceRetirement.runWithRollback({ block.run() }, handle::abort)
        return handle.end()
    }

    /** Value-returning counterpart to [capture] using JDK [Callable]. */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun <T> captureValue(
        name: String,
        options: ScopeOptions = ScopeOptions.defaults(),
        block: Callable<T>,
    ): ScopedCaptureResult<T> {
        val handle = begin(name, options)
        val value = ResourceRetirement.runWithRollback({ block.call() }, handle::abort)
        return ScopedCaptureResult(value, handle.end())
    }
}
