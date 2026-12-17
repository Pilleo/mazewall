package io.mazewall.ffi.internal

import io.mazewall.platform.engine.LiveFailure
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

internal const val LIVE_ABI_VERSION = 1
internal const val LIVE_MAX_WORKERS = 256
internal const val LIVE_MAX_CLASSES = 512
internal const val LIVE_MAX_METHODS = 4096
internal const val LIVE_MAX_FRAMES = 128
internal const val LIVE_MAX_ID = 1152921504606846975L
internal const val LIVE_ARCH_X86_64 = 1
internal const val OPEN_ROUTE = 2
internal const val OPEN0_BINDING = 1
internal const val OPENAT0_BINDING = 2
internal const val ALL_BINDINGS = 3
internal const val PROCESS_TUPLE_SIZE = 3
internal const val COOKIE_INDEX = 0
internal const val START_TICKS_INDEX = 1
internal const val PID_INDEX = 2
internal const val GENERATION_INDEX = 0
internal const val CLASS_COUNT_INDEX = 1
internal const val METHOD_COUNT_INDEX = 2
internal const val ENROLLMENT_TOKEN_START = 3

internal const val STATUS_OK = 0
internal const val STATUS_ABSENT = 1
internal const val STATUS_INCOMPLETE = 2
internal const val STATUS_BUSY = 3
internal const val STATUS_STALE = 4
internal const val STATUS_UNSUPPORTED = 5
internal const val STATUS_INVALID_ARGUMENT = 6
internal const val STATUS_EXHAUSTED = 7
internal const val STATUS_INTERNAL_FAILURE = 8

internal const val MATCH_STATUS_UNAVAILABLE = 0
internal const val MATCH_STATUS_MATCH = 1
internal const val MATCH_STATUS_MALFORMED = 2

internal const val REASON_NONE = 0
internal const val REASON_NO_TASK = 1
internal const val REASON_NO_ACTIVE_INVOCATION = 2
internal const val REASON_CAPTURE_FAILED = 3
internal const val REASON_OVERFLOW = 4
internal const val REASON_UNKNOWN_METHOD = 5
internal const val REASON_NESTED_OR_CALLBACK = 6
internal const val REASON_SLOT_CONTENDED = 7
internal const val REASON_IDENTITY_MISMATCH = 8
internal const val REASON_GENERATION_INVALID = 9
internal const val REASON_SHUTDOWN = 10
internal const val REASON_MISSING_BINDING = 11
internal const val REASON_RUNTIME_MISMATCH = 12
internal const val REASON_ABI_MISMATCH = 13
internal const val REASON_CAPACITY = 14
internal const val REASON_ID_EXHAUSTED = 15
internal const val REASON_MALFORMED = 16
internal const val REASON_NATIVE_FAILURE = 18
internal const val REASON_RETRANSFORM_UNAVAILABLE = 19
internal const val REASON_INSTALLATION_REVOKED = 20
internal const val REASON_NOT_PHYSICALLY_RETIRED = 21
internal const val REASON_CLEANUP_PENDING = 22

internal object LiveStackLayouts {
    val request: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("operation"),
        JAVA_INT.withName("reserved0"),
        JAVA_LONG.withName("process_cookie"),
        JAVA_LONG.withName("process_start_ticks"),
        JAVA_LONG.withName("installation_id"),
        JAVA_LONG.withName("worker_id"),
        JAVA_LONG.withName("task_id"),
        JAVA_LONG.withName("code_generation"),
        JAVA_LONG.withName("invocation_id"),
        JAVA_INT.withName("tgid"),
        JAVA_INT.withName("tid"),
        JAVA_INT.withName("worker_capacity"),
        JAVA_INT.withName("reserved1"),
    )
    val frame: StructLayout = MemoryLayout.structLayout(JAVA_LONG.withName("method_token"), JAVA_LONG.withName("location"))
    val snapshot: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("status"),
        JAVA_INT.withName("reason"),
        JAVA_LONG.withName("process_cookie"),
        JAVA_LONG.withName("process_start_ticks"),
        JAVA_LONG.withName("installation_id"),
        JAVA_LONG.withName("worker_id"),
        JAVA_LONG.withName("task_id"),
        JAVA_LONG.withName("code_generation"),
        JAVA_LONG.withName("invocation_id"),
        JAVA_LONG.withName("parent_invocation_id"),
        JAVA_LONG.withName("publication_id"),
        JAVA_INT.withName("tgid"),
        JAVA_INT.withName("tid"),
        JAVA_INT.withName("binding"),
        JAVA_INT.withName("frame_count"),
        MemoryLayout.sequenceLayout(LIVE_MAX_FRAMES.toLong(), frame).withName("frames"),
    )
    val receipt: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("status"),
        JAVA_INT.withName("reason"),
        JAVA_LONG.withName("process_cookie"),
        JAVA_LONG.withName("process_start_ticks"),
        JAVA_LONG.withName("installation_id"),
        JAVA_LONG.withName("worker_id"),
        JAVA_LONG.withName("task_id"),
        JAVA_LONG.withName("code_generation"),
        JAVA_LONG.withName("invocation_id"),
        JAVA_INT.withName("tgid"),
        JAVA_INT.withName("tid"),
        JAVA_INT.withName("worker_capacity"),
        JAVA_INT.withName("allocated_slots"),
    )
    val info: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("status"),
        JAVA_INT.withName("reason"),
        JAVA_LONG.withName("process_cookie"),
        JAVA_LONG.withName("process_start_ticks"),
        JAVA_INT.withName("tgid"),
        JAVA_INT.withName("arch"),
        JAVA_INT.withName("max_workers"),
        JAVA_INT.withName("max_classes"),
        JAVA_INT.withName("max_methods"),
        JAVA_INT.withName("max_frames"),
        JAVA_INT.withName("binding_mask"),
        JAVA_INT.withName("reserved"),
    )
    val matchRequest: StructLayout = MemoryLayout.structLayout(
        request.withName("request"),
        JAVA_LONG.withName("expected_publication"),
        JAVA_INT.withName("kind"),
        JAVA_INT.withName("flags_bits"),
        JAVA_INT.withName("mode_bits"),
        JAVA_INT.withName("dirfd_bits"),
        JAVA_LONG.withName("path_bits"),
        JAVA_LONG.withName("reserved"),
    )
    private val rawMatchResult: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("status"),
        JAVA_INT.withName("reserved"),
    )
    val matchResult: StructLayout = rawMatchResult.withByteAlignment(JAVA_LONG.byteAlignment())

    val requestBytes = request.byteSize().toInt()
    val snapshotBytes = snapshot.byteSize().toInt()
    val receiptBytes = receipt.byteSize().toInt()
    val infoBytes = info.byteSize().toInt()
    val matchRequestBytes = matchRequest.byteSize().toInt()
    val matchResultBytes = matchResult.byteSize().toInt()
    val alignment = info.byteAlignment()
    val versionOffset = info.byteOffset(groupElement("abi_version"))
    val bytesOffset = info.byteOffset(groupElement("struct_bytes"))
    val statusOffset = info.byteOffset(groupElement("status"))
    val reasonOffset = info.byteOffset(groupElement("reason"))
    val payloadOffset = info.byteOffset(groupElement("process_cookie"))

    val requestVersion = request.byteOffset(groupElement("abi_version"))
    val requestSize = request.byteOffset(groupElement("struct_bytes"))
    val requestOperation = request.byteOffset(groupElement("operation"))
    val requestCookie = request.byteOffset(groupElement("process_cookie"))
    val requestStartTicks = request.byteOffset(groupElement("process_start_ticks"))
    val requestInstallation = request.byteOffset(groupElement("installation_id"))
    val requestWorker = request.byteOffset(groupElement("worker_id"))
    val requestTask = request.byteOffset(groupElement("task_id"))
    val requestGeneration = request.byteOffset(groupElement("code_generation"))
    val requestInvocation = request.byteOffset(groupElement("invocation_id"))
    val requestPid = request.byteOffset(groupElement("tgid"))
    val requestTid = request.byteOffset(groupElement("tid"))
    val requestCapacity = request.byteOffset(groupElement("worker_capacity"))

    val snapshotCookie = snapshot.byteOffset(groupElement("process_cookie"))
    val snapshotStartTicks = snapshot.byteOffset(groupElement("process_start_ticks"))
    val snapshotInstallation = snapshot.byteOffset(groupElement("installation_id"))
    val snapshotWorker = snapshot.byteOffset(groupElement("worker_id"))
    val snapshotTask = snapshot.byteOffset(groupElement("task_id"))
    val snapshotGeneration = snapshot.byteOffset(groupElement("code_generation"))
    val snapshotInvocation = snapshot.byteOffset(groupElement("invocation_id"))
    val snapshotParent = snapshot.byteOffset(groupElement("parent_invocation_id"))
    val snapshotPublication = snapshot.byteOffset(groupElement("publication_id"))
    val snapshotPid = snapshot.byteOffset(groupElement("tgid"))
    val snapshotTid = snapshot.byteOffset(groupElement("tid"))
    val snapshotBinding = snapshot.byteOffset(groupElement("binding"))
    val snapshotCount = snapshot.byteOffset(groupElement("frame_count"))
    val snapshotFrames = snapshot.byteOffset(groupElement("frames"))
    val frameStride = frame.byteSize()
    val frameToken = frame.byteOffset(groupElement("method_token"))
    val frameLocation = frame.byteOffset(groupElement("location"))

    val receiptCookie = receipt.byteOffset(groupElement("process_cookie"))
    val receiptStartTicks = receipt.byteOffset(groupElement("process_start_ticks"))
    val receiptInstallation = receipt.byteOffset(groupElement("installation_id"))
    val receiptWorker = receipt.byteOffset(groupElement("worker_id"))
    val receiptTask = receipt.byteOffset(groupElement("task_id"))
    val receiptGeneration = receipt.byteOffset(groupElement("code_generation"))
    val receiptInvocation = receipt.byteOffset(groupElement("invocation_id"))
    val receiptPid = receipt.byteOffset(groupElement("tgid"))
    val receiptTid = receipt.byteOffset(groupElement("tid"))
    val receiptCapacity = receipt.byteOffset(groupElement("worker_capacity"))
    val receiptSlots = receipt.byteOffset(groupElement("allocated_slots"))

    val infoCookie = info.byteOffset(groupElement("process_cookie"))
    val infoStartTicks = info.byteOffset(groupElement("process_start_ticks"))
    val infoPid = info.byteOffset(groupElement("tgid"))
    val infoArch = info.byteOffset(groupElement("arch"))
    val infoWorkers = info.byteOffset(groupElement("max_workers"))
    val infoClasses = info.byteOffset(groupElement("max_classes"))
    val infoMethods = info.byteOffset(groupElement("max_methods"))
    val infoFrames = info.byteOffset(groupElement("max_frames"))
    val infoBindings = info.byteOffset(groupElement("binding_mask"))
    val infoReserved = info.byteOffset(groupElement("reserved"))

    val matchRequestExpectedPublication = matchRequest.byteOffset(groupElement("expected_publication"))
    val matchRequestKind = matchRequest.byteOffset(groupElement("kind"))
    val matchRequestFlagsBits = matchRequest.byteOffset(groupElement("flags_bits"))
    val matchRequestModeBits = matchRequest.byteOffset(groupElement("mode_bits"))
    val matchRequestDirfdBits = matchRequest.byteOffset(groupElement("dirfd_bits"))
    val matchRequestPathBits = matchRequest.byteOffset(groupElement("path_bits"))
    val matchRequestReserved = matchRequest.byteOffset(groupElement("reserved"))
    val matchResultReserved = matchResult.byteOffset(groupElement("reserved"))
}

internal enum class LiveStackOperation(
    val wire: Int,
) {
    Copy(0),
    Reserve(1),
    Seal(2),
    Register(3),
    Begin(4),
    End(5),
    Invalidate(6),
    RetireWorker(7),
    RetireInstallation(8),
}

internal data class LiveReceipt(
    val installation: Long,
    val worker: Long,
    val task: Long,
)

internal class MalformedResult : IllegalStateException("Malformed live native result")

internal class NativeRefusal(
    val failure: LiveFailure,
) : RuntimeException()
