package io.mazewall.profiler.internal.testing

import kotlinx.coroutines.ThreadContextElement
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * [ThreadContextElement] that enters and exits [ActiveTaskRegistry] task attribution on coroutine
 * resume and suspend boundaries, keeping idle dispatcher workers unattributed while parked.
 */
internal class CoroutineThreadContextElement(
    private val pinnedScopeId: Long,
) : AbstractCoroutineContextElement(Key),
    ThreadContextElement<AutoCloseable?> {
    override fun updateThreadContext(context: CoroutineContext): AutoCloseable? {
        val sid = pinnedScopeId.takeIf { it > 0L } ?: ActiveTaskRegistry.currentScopeId()
        return if (sid > 0L) ActiveTaskRegistry.enterTask(sid) else null
    }

    override fun restoreThreadContext(
        context: CoroutineContext,
        oldState: AutoCloseable?,
    ) {
        oldState?.close()
    }

    private companion object Key : CoroutineContext.Key<CoroutineThreadContextElement>
}

internal fun createCoroutineThreadContextElement(scopeId: Long): CoroutineContext.Element = CoroutineThreadContextElement(scopeId)
