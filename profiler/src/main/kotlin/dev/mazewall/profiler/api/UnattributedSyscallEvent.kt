package dev.mazewall.profiler.api

/** Closed origin classification for an observed syscall whose Java stack could not be attributed. */
public enum class UnattributedEventOrigin {
    UNKNOWN,
    VIRTUAL_THREAD_UNSUPPORTED,
    TORN_OR_UNAVAILABLE,
    AUXILIARY_MISMATCH,
}

/** Per-event record of a syscall that lacked verified Java stack attribution. */
public data class UnattributedSyscallEvent(
    public val syscallName: String,
    public val origin: UnattributedEventOrigin,
    public val path: String? = null,
    public val reason: String? = null,
)
