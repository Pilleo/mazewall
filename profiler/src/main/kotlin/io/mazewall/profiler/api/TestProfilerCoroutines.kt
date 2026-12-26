@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.profiler.internal.testing.CoroutineScopeAttribution
import org.jetbrains.annotations.ApiStatus
import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Returns a [CoroutineContext.Element] backed by `kotlinx.coroutines.ThreadContextElement` that
 * propagates [TestProfiler] scope attribution across coroutine dispatcher hops and suspension points.
 *
 * Requires `org.jetbrains.kotlinx:kotlinx-coroutines-core` on the runtime classpath; throws
 * [IllegalStateException] when absent.
 */
@MazewallExperimental
@ApiStatus.Experimental
public fun TestProfiler.coroutineContext(scopeId: Long = currentScopeId()): CoroutineContext.Element = CoroutineScopeAttribution.createElement(scopeId)
