package io.mazewall.profiler.internal.stackslot

/** Origin classification for a single syscall's JVMTI TLS stack-slot read. */
internal enum class StackSlotOrigin {
    CAPTURED,
    UNKNOWN,
    VIRTUAL_THREAD_UNSUPPORTED,
    TORN_OR_UNAVAILABLE,
}

/** Exact JVM frame metadata decoded from the target's append-only stack-slot dictionary. */
internal data class StackSlotFrame(
    val owner: String,
    val name: String,
    val descriptor: String,
    val bci: Int,
)

/** Outcome of reading a tracee thread's JVMTI seqlock TLS slot inside a validated `USER_NOTIF` trap. */
internal sealed interface StackSlotReadResult {
    data class Captured(
        val frames: List<StackSlotFrame>,
        val invocationId: Long,
    ) : StackSlotReadResult

    data object Unknown : StackSlotReadResult

    data object VirtualThreadUnsupported : StackSlotReadResult

    data class TornOrUnavailable(
        val reason: String,
    ) : StackSlotReadResult
}

/** Per-origin counters accumulated during a `SUBPROCESS_USER_NOTIF` + stack-slot session. */
internal data class StackSlotOriginCounts(
    val captured: Int = 0,
    val unknown: Int = 0,
    val virtualThreadUnsupported: Int = 0,
    val tornOrUnavailable: Int = 0,
) {
    fun increment(result: StackSlotReadResult): StackSlotOriginCounts =
        when (result) {
            is StackSlotReadResult.Captured -> copy(captured = captured + 1)
            StackSlotReadResult.Unknown -> copy(unknown = unknown + 1)
            StackSlotReadResult.VirtualThreadUnsupported -> copy(virtualThreadUnsupported = virtualThreadUnsupported + 1)
            is StackSlotReadResult.TornOrUnavailable -> copy(tornOrUnavailable = tornOrUnavailable + 1)
        }

    fun isEmpty(): Boolean = captured == 0 && unknown == 0 && virtualThreadUnsupported == 0 && tornOrUnavailable == 0

    fun formatDiagnostic(): String =
        "stack_origin_counts=captured:$captured,unknown:$unknown," +
            "virtual_thread_unsupported:$virtualThreadUnsupported,torn_or_unavailable:$tornOrUnavailable"
}
