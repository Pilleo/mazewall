package dev.mazewall.profiler.internal.stackslot

/** Origin classification for a single syscall's JVMTI TLS stack-slot read. */
internal enum class StackSlotOrigin {
    CAPTURED,
    UNKNOWN,
    VIRTUAL_THREAD_UNSUPPORTED,
    TORN_OR_UNAVAILABLE,
    AUXILIARY_MISMATCH,
}

/**
 * Closed inbound classification of `mw_stack_slot_v1::binding_kind` (`ADR-006`).
 * Unrecognized raw values decode to [Unknown] and fail closed during compatibility validation.
 */
internal sealed interface SlotBindingKind {
    data object Open0 : SlotBindingKind

    data object Openat0 : SlotBindingKind

    data object Unlink0 : SlotBindingKind

    data object Unlinkat0 : SlotBindingKind

    data object Mkdir0 : SlotBindingKind

    data object Rmdir0 : SlotBindingKind

    data object Rename0 : SlotBindingKind

    data object Renameat0 : SlotBindingKind

    data object Chmod0 : SlotBindingKind

    data object Connect0 : SlotBindingKind

    data object Bind0 : SlotBindingKind

    data object ForkAndExec : SlotBindingKind

    data object FisOpen0 : SlotBindingKind

    data object FosOpen0 : SlotBindingKind

    data object RafOpen0 : SlotBindingKind

    data object UnixDomainConnect0 : SlotBindingKind

    data object UnixDomainBind0 : SlotBindingKind

    data object Link0 : SlotBindingKind

    data object Symlink0 : SlotBindingKind

    data object Chown0 : SlotBindingKind

    data object Lchown0 : SlotBindingKind

    data object Fchown0 : SlotBindingKind

    data object Fchmod0 : SlotBindingKind

    data object Fchmodat0 : SlotBindingKind

    data object Futimens0 : SlotBindingKind

    data object Utimensat0 : SlotBindingKind

    data object Truncate0 : SlotBindingKind

    data object NetSocket0 : SlotBindingKind

    data object UnixDomainSocket0 : SlotBindingKind

    data object RafSetLength0 : SlotBindingKind

    data object UfsCreateFileExclusively0 : SlotBindingKind

    data object UfsDelete0 : SlotBindingKind

    data object UfsCreateDirectory0 : SlotBindingKind

    data object UfsRename0 : SlotBindingKind

    data object UfsSetPermission0 : SlotBindingKind

    data object UfsSetLastModifiedTime0 : SlotBindingKind

    data object UfsSetReadOnly0 : SlotBindingKind

    data class Unknown(
        val raw: Int,
    ) : SlotBindingKind

    companion object {
        internal const val RAW_OPEN0: Int = 1
        internal const val RAW_OPENAT0: Int = 2
        internal const val RAW_UNLINK0: Int = 3
        internal const val RAW_UNLINKAT0: Int = 4
        internal const val RAW_MKDIR0: Int = 5
        internal const val RAW_RMDIR0: Int = 6
        internal const val RAW_RENAME0: Int = 7
        internal const val RAW_RENAMEAT0: Int = 8
        internal const val RAW_CHMOD0: Int = 9
        internal const val RAW_CONNECT0: Int = 10
        internal const val RAW_BIND0: Int = 11
        internal const val RAW_FORK_AND_EXEC: Int = 12
        internal const val RAW_FIS_OPEN0: Int = 13
        internal const val RAW_FOS_OPEN0: Int = 14
        internal const val RAW_RAF_OPEN0: Int = 15
        internal const val RAW_UNIX_DOMAIN_CONNECT0: Int = 16
        internal const val RAW_UNIX_DOMAIN_BIND0: Int = 17
        internal const val RAW_LINK0: Int = 18
        internal const val RAW_SYMLINK0: Int = 19
        internal const val RAW_CHOWN0: Int = 20
        internal const val RAW_LCHOWN0: Int = 21
        internal const val RAW_FCHOWN0: Int = 22
        internal const val RAW_FCHMOD0: Int = 23
        internal const val RAW_FCHMODAT0: Int = 24
        internal const val RAW_FUTIMENS0: Int = 25
        internal const val RAW_UTIMENSAT0: Int = 26
        internal const val RAW_TRUNCATE0: Int = 27
        internal const val RAW_NET_SOCKET0: Int = 28
        internal const val RAW_UNIX_DOMAIN_SOCKET0: Int = 29
        internal const val RAW_RAF_SET_LENGTH0: Int = 30
        internal const val RAW_UFS_CREATE_FILE_EXCLUSIVELY0: Int = 31
        internal const val RAW_UFS_DELETE0: Int = 32
        internal const val RAW_UFS_CREATE_DIRECTORY0: Int = 33
        internal const val RAW_UFS_RENAME0: Int = 34
        internal const val RAW_UFS_SET_PERMISSION0: Int = 35
        internal const val RAW_UFS_SET_LAST_MODIFIED_TIME0: Int = 36
        internal const val RAW_UFS_SET_READ_ONLY0: Int = 37

        private val RAW_TO_KIND: Map<Int, SlotBindingKind> =
            mapOf(
                RAW_OPEN0 to Open0,
                RAW_OPENAT0 to Openat0,
                RAW_UNLINK0 to Unlink0,
                RAW_UNLINKAT0 to Unlinkat0,
                RAW_MKDIR0 to Mkdir0,
                RAW_RMDIR0 to Rmdir0,
                RAW_RENAME0 to Rename0,
                RAW_RENAMEAT0 to Renameat0,
                RAW_CHMOD0 to Chmod0,
                RAW_CONNECT0 to Connect0,
                RAW_BIND0 to Bind0,
                RAW_FORK_AND_EXEC to ForkAndExec,
                RAW_FIS_OPEN0 to FisOpen0,
                RAW_FOS_OPEN0 to FosOpen0,
                RAW_RAF_OPEN0 to RafOpen0,
                RAW_UNIX_DOMAIN_CONNECT0 to UnixDomainConnect0,
                RAW_UNIX_DOMAIN_BIND0 to UnixDomainBind0,
                RAW_LINK0 to Link0,
                RAW_SYMLINK0 to Symlink0,
                RAW_CHOWN0 to Chown0,
                RAW_LCHOWN0 to Lchown0,
                RAW_FCHOWN0 to Fchown0,
                RAW_FCHMOD0 to Fchmod0,
                RAW_FCHMODAT0 to Fchmodat0,
                RAW_FUTIMENS0 to Futimens0,
                RAW_UTIMENSAT0 to Utimensat0,
                RAW_TRUNCATE0 to Truncate0,
                RAW_NET_SOCKET0 to NetSocket0,
                RAW_UNIX_DOMAIN_SOCKET0 to UnixDomainSocket0,
                RAW_RAF_SET_LENGTH0 to RafSetLength0,
                RAW_UFS_CREATE_FILE_EXCLUSIVELY0 to UfsCreateFileExclusively0,
                RAW_UFS_DELETE0 to UfsDelete0,
                RAW_UFS_CREATE_DIRECTORY0 to UfsCreateDirectory0,
                RAW_UFS_RENAME0 to UfsRename0,
                RAW_UFS_SET_PERMISSION0 to UfsSetPermission0,
                RAW_UFS_SET_LAST_MODIFIED_TIME0 to UfsSetLastModifiedTime0,
                RAW_UFS_SET_READ_ONLY0 to UfsSetReadOnly0,
            )

        fun fromRaw(raw: Int): SlotBindingKind = RAW_TO_KIND[raw] ?: Unknown(raw)
    }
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
        val bindingKind: SlotBindingKind = SlotBindingKind.Unknown(0),
        val primaryOperand: Long = 0L,
        val hasOverflowOrTruncation: Boolean = false,
    ) : StackSlotReadResult

    data object Unknown : StackSlotReadResult

    data object VirtualThreadUnsupported : StackSlotReadResult

    data class TornOrUnavailable(
        val reason: String,
    ) : StackSlotReadResult

    data class AuxiliaryMismatch(
        val bindingKind: SlotBindingKind,
        val syscallName: String,
    ) : StackSlotReadResult
}

/** Monotonic saturation counters recorded in `mw_stack_dict_v1` header (ABI v3). */
internal data class StackSlotSaturationStats(
    val slotOverflows: Long = 0L,
    val dictEntryOverflows: Long = 0L,
    val dictStringOverflows: Long = 0L,
    val truncatedFrames: Long = 0L,
) {
    fun hasOverflow(): Boolean = slotOverflows > 0L || dictEntryOverflows > 0L || dictStringOverflows > 0L || truncatedFrames > 0L

    fun formatWarning(): String =
        "stack_slot_saturation=" +
            "slot_overflows:$slotOverflows," +
            "dict_entry_overflows:$dictEntryOverflows," +
            "dict_string_overflows:$dictStringOverflows," +
            "truncated_frames:$truncatedFrames"
}

/** Per-origin counters accumulated during a `SUBPROCESS_USER_NOTIF` + stack-slot session. */
internal data class StackSlotOriginCounts(
    val captured: Int = 0,
    val unknown: Int = 0,
    val virtualThreadUnsupported: Int = 0,
    val tornOrUnavailable: Int = 0,
    val auxiliaryMismatch: Int = 0,
) {
    fun increment(result: StackSlotReadResult): StackSlotOriginCounts =
        when (result) {
            is StackSlotReadResult.Captured -> copy(captured = captured + 1)
            StackSlotReadResult.Unknown -> copy(unknown = unknown + 1)
            StackSlotReadResult.VirtualThreadUnsupported -> copy(virtualThreadUnsupported = virtualThreadUnsupported + 1)
            is StackSlotReadResult.TornOrUnavailable -> copy(tornOrUnavailable = tornOrUnavailable + 1)
            is StackSlotReadResult.AuxiliaryMismatch -> copy(auxiliaryMismatch = auxiliaryMismatch + 1)
        }

    fun isEmpty(): Boolean = captured == 0 && unknown == 0 && virtualThreadUnsupported == 0 && tornOrUnavailable == 0 && auxiliaryMismatch == 0

    fun formatDiagnostic(): String =
        "stack_origin_counts=captured:$captured,unknown:$unknown," +
            "virtual_thread_unsupported:$virtualThreadUnsupported,torn_or_unavailable:$tornOrUnavailable," +
            "auxiliary_mismatch:$auxiliaryMismatch"
}
