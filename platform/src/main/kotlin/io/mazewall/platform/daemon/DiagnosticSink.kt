package io.mazewall.platform.daemon

internal enum class DiagnosticLevel {
    INFO,
    WARN,
    ERROR,
}

/**
 * Zero-dependency diagnostic output sink for daemon and pre-seccomp runtime paths where
 * JUL or structured loggers may not be initialized or safe to call.
 */
internal fun interface DiagnosticSink {
    fun emit(
        level: DiagnosticLevel,
        tag: String,
        message: String,
    )

    companion object {
        val STDERR: DiagnosticSink = DiagnosticSink { level, tag, message ->
            System.err.println(formatLine(level, tag, message))
        }

        val NOOP: DiagnosticSink = DiagnosticSink { _, _, _ -> }

        internal fun formatLine(
            level: DiagnosticLevel,
            tag: String,
            message: String,
        ): String =
            when (level) {
                DiagnosticLevel.WARN -> "[$tag-WARN] $message"
                DiagnosticLevel.INFO, DiagnosticLevel.ERROR -> "[$tag] $message"
            }
    }
}
