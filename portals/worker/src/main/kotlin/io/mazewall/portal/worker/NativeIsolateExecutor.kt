package io.mazewall.portal.worker

import io.mazewall.platform.lifecycle.MazewallInternal

/** Outcome of executing a single portal RPC inside an isolated native micro-heap. */
@MazewallInternal
public sealed interface NativeIsolateOutcome {
    public class Success(
        public val payload: ByteArray,
    ) : NativeIsolateOutcome

    public data class GuestFailure(
        public val message: String,
    ) : NativeIsolateOutcome

    public data class Unsupported(
        public val reason: String,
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
