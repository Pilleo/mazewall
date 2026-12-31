package dev.mazewall.platform.daemon

import dev.mazewall.platform.lifecycle.MazewallInternal

@MazewallInternal
public enum class DiagnosticLevel {
    INFO,
    WARN,
    ERROR,
}

/**
 * Zero-dependency diagnostic output sink for daemon and pre-seccomp runtime paths where
 * JUL or structured loggers may not be initialized or safe to call.
 */
@MazewallInternal
public fun interface DiagnosticSink {
    public fun emit(
        level: DiagnosticLevel,
        tag: String,
        message: String,
    )

    public companion object {
        public val STDERR: DiagnosticSink = DiagnosticSink { level, tag, message ->
            System.err.println(formatLine(level, tag, message))
        }

        public val NOOP: DiagnosticSink = DiagnosticSink { _, _, _ -> }

        public fun formatLine(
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
