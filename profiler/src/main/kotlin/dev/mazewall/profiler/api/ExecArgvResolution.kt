package dev.mazewall.profiler.api

/** Heap-only evidence for `execve`/`execveat` argv capture. */
internal sealed interface ExecArgvResolution {
    data object NotApplicable : ExecArgvResolution

    class Resolved(
        argv: List<String>,
    ) : ExecArgvResolution {
        val argv: List<String> = java.util.List.copyOf(argv)

        override fun equals(other: Any?): Boolean = other is Resolved && argv == other.argv

        override fun hashCode(): Int = argv.hashCode()

        override fun toString(): String = "Resolved(argv=$argv)"
    }

    data class Failed(
        val reason: Reason,
        val detail: String,
    ) : ExecArgvResolution

    enum class Reason {
        NOT_CAPTURED,
        INVALID_POINTER,
        MEMORY_READ_FAILED,
        TRUNCATED,
        TOO_MANY_ARGS,
    }
}

internal fun legacyExecArgvResolution(name: String): ExecArgvResolution =
    if (name.equals("EXECVE", ignoreCase = true) || name.equals("EXECVEAT", ignoreCase = true)) {
        ExecArgvResolution.Failed(ExecArgvResolution.Reason.NOT_CAPTURED, "EXECVE argv was not captured")
    } else {
        ExecArgvResolution.NotApplicable
    }
