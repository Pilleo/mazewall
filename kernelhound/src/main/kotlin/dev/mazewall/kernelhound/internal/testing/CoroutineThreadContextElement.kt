@file:OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package dev.mazewall.kernelhound.internal.testing

import kotlinx.coroutines.CopyableThreadContextElement
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * [CopyableThreadContextElement] that enters and exits [ActiveTaskRegistry] task attribution on
 * coroutine resume and suspend boundaries, keeping idle dispatcher workers unattributed while
 * parked and capturing the launching scope for child coroutines when created dynamically (`0L`).
 */
internal class CoroutineThreadContextElement(
    private val pinnedScopeId: Long,
) : AbstractCoroutineContextElement(Key),
    CopyableThreadContextElement<AutoCloseable?> {
    override fun copyForChild(): CopyableThreadContextElement<AutoCloseable?> {
        if (pinnedScopeId > 0L) return this
        val parentSid = ActiveTaskRegistry.currentScopeId()
        return if (parentSid > 0L) CoroutineThreadContextElement(parentSid) else this
    }

    override fun mergeForChild(overwritingElement: CoroutineContext.Element): CoroutineContext =
        if (overwritingElement is CoroutineThreadContextElement) {
            overwritingElement.copyForChild()
        } else {
            overwritingElement
        }

    override fun updateThreadContext(context: CoroutineContext): AutoCloseable? {
        val sid = pinnedScopeId.takeIf { it > 0L } ?: ActiveTaskRegistry.currentScopeId(useGlobalFallback = false)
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
