@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.testing.internal.testing.CoroutineScopeAttribution
import org.jetbrains.annotations.ApiStatus
import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Returns a [CoroutineContext.Element] backed by `kotlinx.coroutines.CopyableThreadContextElement`
 * that propagates [TestProfiler] scope attribution across coroutine dispatcher hops and suspension
 * points.
 *
 * Scope selection semantics:
 * - `scopeId > 0L`: pins this element and its child coroutines to [scopeId].
 * - `scopeId == 0L`: dynamic mode — child coroutines launched inside an active [TestProfiler] scope
 *   capture that launching scope so they never jump scopes across suspension points; when no scope
 *   is active at launch or resume time, no binding is entered.
 * - `scopeId < 0L`: fails fast with [IllegalArgumentException].
 *
 * Requires `org.jetbrains.kotlinx:kotlinx-coroutines-core` on the runtime classpath; throws
 * [IllegalStateException] when absent.
 */
@MazewallExperimental
@ApiStatus.Experimental
public fun TestProfiler.coroutineContext(scopeId: Long = currentScopeId()): CoroutineContext.Element {
    require(scopeId >= 0L) { "scopeId must be >= 0 (0 = dynamic, > 0 = pinned; got $scopeId)" }
    return CoroutineScopeAttribution.createElement(scopeId)
}
