package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeStackFrame

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared frame-normalization and signature-matching helpers used by both
 * [dev.mazewall.sbob.core.SinkSiteReconciler] and [dev.mazewall.sbob.core.ResilienceCoverageReconciler].
 */
internal object FrameMatchingSupport {
    private val jdkPrefixes = listOf("java/", "javax/", "jdk/", "sun/", "com/sun/")

    fun isJdkFrame(frame: RuntimeStackFrame): Boolean {
        val norm = normalizeClass(frame.className)
        return jdkPrefixes.any(norm::startsWith)
    }

    fun frameKey(frame: RuntimeStackFrame): String = "${normalizeClass(frame.className)}#${frame.methodName}"

    fun fullFrameSignature(frame: RuntimeStackFrame): String? = frame.descriptor?.takeIf(String::isNotBlank)?.let { "${frameKey(frame)}$it" }

    fun methodKey(sig: String): String = sig.substringBefore('(')

    fun normalizeClass(raw: String): String = raw.replace('.', '/')
}
