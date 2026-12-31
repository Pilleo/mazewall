package dev.mazewall.kernelhound.internal.testing

import kotlin.coroutines.CoroutineContext

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Soft-dependency bridge checking for `kotlinx.coroutines.ThreadContextElement` and
 * `kotlinx.coroutines.CopyableThreadContextElement` on the runtime classpath before loading
 * [CoroutineThreadContextElement].
 */
internal object CoroutineScopeAttribution {
    private const val THREAD_CONTEXT_ELEMENT_CLASS = "kotlinx.coroutines.ThreadContextElement"
    private const val COPYABLE_THREAD_CONTEXT_ELEMENT_CLASS = "kotlinx.coroutines.CopyableThreadContextElement"
    private const val MISSING_COROUTINES_MESSAGE =
        "KernelHound.coroutineContext() requires org.jetbrains.kotlinx:kotlinx-coroutines-core on the runtime classpath."

    fun createElement(scopeId: Long): CoroutineContext.Element =
        try {
            ensureCoroutinesPresent()
            createCoroutineThreadContextElement(scopeId)
        } catch (ex: ClassNotFoundException) {
            throw IllegalStateException(MISSING_COROUTINES_MESSAGE, ex)
        } catch (ex: LinkageError) {
            throw IllegalStateException(MISSING_COROUTINES_MESSAGE, ex)
        }

    private fun ensureCoroutinesPresent() {
        val loader = CoroutineScopeAttribution::class.java.classLoader
        Class.forName(THREAD_CONTEXT_ELEMENT_CLASS, false, loader)
        Class.forName(COPYABLE_THREAD_CONTEXT_ELEMENT_CLASS, false, loader)
    }
}
