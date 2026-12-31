package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.CoroutineScopeAttribution
import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Returns a [CoroutineContext.Element] backed by `kotlinx.coroutines.CopyableThreadContextElement`
 * that propagates [KernelHound] scope attribution across coroutine dispatcher hops and suspension
 * points.
 *
 * Scope selection semantics:
 * - `scopeId > 0L`: pins this element and its child coroutines to [scopeId].
 * - `scopeId == 0L`: dynamic mode — child coroutines launched inside an active [KernelHound] scope
 *   capture that launching scope so they never jump scopes across suspension points; when no scope
 *   is active at launch or resume time, no binding is entered.
 * - `scopeId < 0L`: fails fast with [IllegalArgumentException].
 *
 * Requires `org.jetbrains.kotlinx:kotlinx-coroutines-core` on the runtime classpath; throws
 * [IllegalStateException] when absent.
 */
public fun KernelHound.coroutineContext(scopeId: Long = currentScopeId()): CoroutineContext.Element {
    require(scopeId >= 0L) { "scopeId must be >= 0 (0 = dynamic, > 0 = pinned; got $scopeId)" }
    return CoroutineScopeAttribution.createElement(scopeId)
}
