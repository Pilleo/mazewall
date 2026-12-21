package io.mazewall.profiler.internal.engine
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionCause
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.combinePathResolution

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
