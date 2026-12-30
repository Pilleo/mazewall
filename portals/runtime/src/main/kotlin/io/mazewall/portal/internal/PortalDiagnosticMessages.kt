package io.mazewall.portal.internal

import io.mazewall.portal.PortalWorkerCrashReport

internal class DirectStartupFailure(
    val message: String,
    val cause: Throwable?,
)

/** Extracts actionable worker startup/crash root causes and classpath hints for public exception messages. */
internal object PortalDiagnosticMessages {
    private const val STARTUP_REJECTED_PREFIX = "portal worker startup rejected:"
    private const val WORKER_FAILED_PREFIX = "portal worker failed:"
    private const val READY_MARKER = "MAZEWALL_PORTAL_WORKER_READY"
    private const val PARENT_AUTH_PENDING_MARKER = "MAZEWALL_PORTAL_PARENT_AUTH_PENDING"
    private const val MAX_DIAGNOSTIC_DETAIL_CHARS = 512
    private const val MISSING_CLASS_HINT =
        " (hint: if this class belongs to a guest dependency JAR, add it to " +
            "PortalIsolateConfig.guestJarAllowlist or META-INF/mazewall/worker-deps.txt)"

    fun extractWorkerFailureLine(lines: List<String>): String? =
        lines.lastOrNull { line ->
            STARTUP_REJECTED_PREFIX in line || WORKER_FAILED_PREFIX in line
        }

    fun extractBestStartupLine(lines: List<String>): String? =
        extractWorkerFailureLine(lines)
            ?: lines.lastOrNull { line ->
                val trimmed = line.trim()
                trimmed.isNotEmpty() && trimmed != READY_MARKER && trimmed != PARENT_AUTH_PENDING_MARKER
            }

    fun missingClassHint(text: String): String =
        if ("ClassNotFoundException" in text || ("NoClassDefFoundError" in text && "Could not initialize class" !in text)) {
            MISSING_CLASS_HINT
        } else {
            ""
        }

    fun formatStartupFailureMessage(
        isolationGroup: String,
        primaryCause: Throwable,
        lines: List<String>,
    ): String {
        val diagnostic = extractBestStartupLine(lines)?.trim()?.take(MAX_DIAGNOSTIC_DETAIL_CHARS)
        val detail =
            diagnostic
                ?: primaryCause.message?.takeIf(String::isNotBlank)
                ?: primaryCause.javaClass.simpleName
        return "portal worker ($isolationGroup) failed to start: $detail${missingClassHint(detail)}"
    }

    fun formatRuntimeCrashMessage(
        cause: Throwable,
        crash: PortalWorkerCrashReport?,
    ): String {
        val diagnostic = crash
            ?.lastOutputLines
            ?.let(::extractWorkerFailureLine)
            ?.trim()
            ?.take(MAX_DIAGNOSTIC_DETAIL_CHARS)
        if (diagnostic != null) {
            return "portal RPC failed: $diagnostic${missingClassHint(diagnostic)}"
        }
        val detail =
            crash?.reason?.takeIf(String::isNotBlank)
                ?: cause.message?.takeIf(String::isNotBlank)
        return if (detail != null) {
            "portal RPC failed ($detail)${missingClassHint(detail)}"
        } else {
            "portal RPC failed"
        }
    }
}
