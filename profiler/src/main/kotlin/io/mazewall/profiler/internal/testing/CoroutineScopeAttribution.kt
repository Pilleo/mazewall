package io.mazewall.profiler.internal.testing

import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Soft-dependency bridge checking for `kotlinx.coroutines.ThreadContextElement` on the runtime
 * classpath before loading [CoroutineThreadContextElement].
 */
internal object CoroutineScopeAttribution {
    private const val THREAD_CONTEXT_ELEMENT_CLASS = "kotlinx.coroutines.ThreadContextElement"
    private const val MISSING_COROUTINES_MESSAGE =
        "TestProfiler.coroutineContext() requires org.jetbrains.kotlinx:kotlinx-coroutines-core on the runtime classpath."

    fun createElement(scopeId: Long): CoroutineContext.Element {
        ensureCoroutinesPresent()
        return createCoroutineThreadContextElement(scopeId)
    }

    private fun ensureCoroutinesPresent() {
        try {
            Class.forName(THREAD_CONTEXT_ELEMENT_CLASS, false, CoroutineScopeAttribution::class.java.classLoader)
        } catch (ex: ClassNotFoundException) {
            throw IllegalStateException(MISSING_COROUTINES_MESSAGE, ex)
        }
    }
}
