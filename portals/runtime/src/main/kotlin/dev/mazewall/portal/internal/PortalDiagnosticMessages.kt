package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalWorkerCrashReport

internal class DirectStartupFailure(
    val message: String,
    val cause: Throwable?,
)

/** Extracts actionable worker startup/crash root causes and classpath hints for public exception messages. */
internal object PortalDiagnosticMessages {
    private const val STARTUP_REJECTED_PREFIX = "portal worker startup rejected:"
    private const val WORKER_FAILED_PREFIX = "portal worker failed:"
    private const val NATIVE_WORKER_FAILED_PREFIX = "native portal worker failed:"
    private const val READY_MARKER = "MAZEWALL_PORTAL_WORKER_READY"
    private const val PARENT_AUTH_PENDING_MARKER = "MAZEWALL_PORTAL_PARENT_AUTH_PENDING"
    private const val MAX_DIAGNOSTIC_DETAIL_CHARS = 768
    private const val MAX_STDERR_TAIL_LINES = 8
    private val CODE_32_PATTERN = Regex("\\bcode\\s+32\\b", RegexOption.IGNORE_CASE)
    private const val MISSING_CLASS_HINT =
        " (hint: if this class belongs to a guest dependency JAR, add it to " +
            "PortalIsolateConfig.guestJarAllowlist or META-INF/mazewall/worker-deps.txt)"
    private const val NATIVE_ISOLATE_CODE_32_HINT =
        " (hint: GraalVM Native Image under pre-exec Landlock ProcAccess.NONE requires linking " +
            "META-INF/mazewall/native/portal_native_pthread_entry.c with -Wl,--wrap=main and -lpthread)"

    fun extractWorkerFailureLine(lines: List<String>): String? =
        lines.lastOrNull { line ->
            STARTUP_REJECTED_PREFIX in line || WORKER_FAILED_PREFIX in line || NATIVE_WORKER_FAILED_PREFIX in line
        }

    fun extractBestStartupLine(lines: List<String>): String? =
        extractWorkerFailureLine(lines)
            ?: nonMarkerLines(lines).lastOrNull()

    fun missingClassHint(text: String): String =
        if ("ClassNotFoundException" in text || ("NoClassDefFoundError" in text && "Could not initialize class" !in text)) {
            MISSING_CLASS_HINT
        } else {
            ""
        }

    fun nativeIsolateCode32Hint(
        lines: List<String>,
        detail: String,
    ): String {
        val combined = if (lines.isEmpty()) detail else (lines.joinToString("\n") + "\n" + detail)
        val isCode32 =
            "Failed to create the main Isolate" in combined ||
                "UNKNOWN_STACK_BOUNDARIES" in combined ||
                CODE_32_PATTERN.containsMatchIn(combined)
        return if (isCode32) NATIVE_ISOLATE_CODE_32_HINT else ""
    }

    fun formatStartupFailureMessage(
        isolationGroup: String,
        primaryCause: Throwable,
        lines: List<String>,
    ): String {
        val filtered = nonMarkerLines(lines)
        val explicitFailure = extractWorkerFailureLine(filtered)?.trim()?.take(MAX_DIAGNOSTIC_DETAIL_CHARS)
        val tail =
            if (filtered.isNotEmpty()) {
                filtered.takeLast(MAX_STDERR_TAIL_LINES).joinToString(" | ").take(MAX_DIAGNOSTIC_DETAIL_CHARS)
            } else {
                null
            }
        val detail =
            explicitFailure
                ?: tail
                ?: primaryCause.message?.takeIf(String::isNotBlank)
                ?: primaryCause.javaClass.simpleName
        return "portal worker ($isolationGroup) failed to start: $detail${missingClassHint(detail)}${nativeIsolateCode32Hint(filtered, detail)}"
    }

    private fun nonMarkerLines(lines: List<String>): List<String> =
        lines.map(String::trim).filter { trimmed ->
            trimmed.isNotEmpty() && trimmed != READY_MARKER && trimmed != PARENT_AUTH_PENDING_MARKER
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
