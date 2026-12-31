package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Outcome of executing a single portal RPC inside an isolated native micro-heap. */
@MazewallInternal
public sealed interface NativeIsolateOutcome {
    @MazewallInternal
    public class Success(
        public val payload: ByteArray,
    ) : NativeIsolateOutcome

    @MazewallInternal
    public data class GuestFailure(
        public val message: String,
    ) : NativeIsolateOutcome

    @MazewallInternal
    public data class Unsupported(
        public val reason: String,
    ) : NativeIsolateOutcome

    @MazewallInternal
    public data class UnknownMethod(
        public val methodWire: Int,
    ) : NativeIsolateOutcome
}

/**
 * Service provider implemented by the opt-in GraalVM Native Image source set to execute
 * each portal RPC inside a freshly created and torn down `Isolate`.
 */
@MazewallInternal
public interface NativeIsolateExecutor {
    public fun isAvailable(): Boolean

    public fun execute(
        methodWire: Int,
        payload: ByteArray,
        rawFds: IntArray,
        maxResponseBytes: Int,
    ): NativeIsolateOutcome
}
