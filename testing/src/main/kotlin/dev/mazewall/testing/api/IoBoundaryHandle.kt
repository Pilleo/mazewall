package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Handle for a non-lexical [TestProfiler.beginIoBoundary] verification window (for example,
 * JUnit `@BeforeEach` / `@AfterEach` hooks).
 *
 * Must be closed on its opener thread in strict LIFO order via [end] (drains commits, finalizes
 * checks, and throws [MazewallAssertionError] on violations) or [abort] (rolls back without throwing
 * assertion errors). Calling [end] out of order, from another thread, or after [end]/[abort] throws
 * [IllegalStateException] without corrupting the active scope stack.
 *
 * When nested inside a lexical [TestProfiler.assertIoBoundary], [TestProfiler.wrapThreadFactory]
 * prefers the inherited lexical `ScopedValue` over the non-lexical thread-local stack;
 * [TestProfiler.wrap], [TestProfiler.wrapRunnable], [TestProfiler.wrapCallable],
 * [TestProfiler.currentScopeId], and [coroutineContext] read the thread-local stack first.
 */
@MazewallExperimental
@ApiStatus.Experimental
public interface IoBoundaryHandle : AutoCloseable {
    /** Active scope identifier bound for [TestProfiler.wrap] and [TestProfiler.currentScopeId], or `0` if skipped. */
    public val scopeId: Long

    /** `true` when [TestProfiler.beginIoBoundary] returned a no-op handle due to [OnUnsupportedPlatform] skipping. */
    public val isSkipped: Boolean

    /** Closes the scope, waits `orphanWindow` if configured, finalizes checks, and throws [MazewallAssertionError] on violations. */
    public fun end()

    /** Rolls back the scope without throwing [MazewallAssertionError]; clean no-op if already ended or aborted. */
    public fun abort()

    /** Delegates to [abort] so Java `try-with-resources` and Kotlin `.use {}` never mask primary failures. */
    override fun close() {
        abort()
    }
}
