package dev.mazewall.profiler.internal.engine
import dev.mazewall.profiler.api.PathResolutionCause

/** A bounded process-memory string read before path normalization. All fields are heap values. */
internal sealed interface PathStringRead {
    data class Text(
        val value: String,
    ) : PathStringRead

    data object Missing : PathStringRead

    data class Denied(
        val cause: PathResolutionCause,
    ) : PathStringRead

    data class Truncated(
        val preview: String,
        val bytesRead: Int,
    ) : PathStringRead
}
