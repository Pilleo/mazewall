package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.LiveFailure
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

@MazewallInternal
public const val LIVE_ABI_VERSION: Int = 1

@MazewallInternal
public const val LIVE_MAX_WORKERS: Int = 256

@MazewallInternal
public const val LIVE_MAX_CLASSES: Int = 512

@MazewallInternal
public const val LIVE_MAX_METHODS: Int = 4096

@MazewallInternal
public const val LIVE_MAX_FRAMES: Int = 128

@MazewallInternal
public const val LIVE_MAX_ID: Long = 1152921504606846975L

@MazewallInternal
public const val LIVE_ARCH_X86_64: Int = 1

/** Kernel syscall route number for Linux x86_64 `SYS_open` (aarch64 has no `open` syscall; `SYS_openat = 56` remains gated). */
@MazewallInternal
public const val OPEN_ROUTE: Int = 2

/** Kernel syscall route number for Linux x86_64 `SYS_openat` (decoupled from JNI [OPENAT0_BINDING]). */
@MazewallInternal
public const val OPENAT_ROUTE: Int = 257

/** JNI binding ID for `sun.nio.fs.UnixNativeDispatcher.open0` (decoupled from kernel syscall route numbers). */
@MazewallInternal
public const val OPEN0_BINDING: Int = 1

/** JNI binding ID for `sun.nio.fs.UnixNativeDispatcher.openat0` (decoupled from kernel syscall route numbers). */
@MazewallInternal
public const val OPENAT0_BINDING: Int = 2

/** JNI binding ID for `java.io.FileInputStream.open0`. */
@MazewallInternal
public const val FIS_OPEN0_BINDING: Int = 3

/** JNI binding ID for `java.io.FileOutputStream.open0`. */
@MazewallInternal
public const val FOS_OPEN0_BINDING: Int = 4

/** JNI binding ID for `java.io.RandomAccessFile.open0`. */
@MazewallInternal
public const val RAF_OPEN0_BINDING: Int = 5

@MazewallInternal
public const val PATH_DIGEST_BYTES: Int = 32

@MazewallInternal
public const val ALL_BINDINGS: Int = 31

internal fun resolveRouteBindingMask(routeSubset: List<Int>): Int =
    routeSubset.fold(0) { bits, route ->
        when (route) {
            OPEN_ROUTE -> bits or OPEN0_BINDING
            OPENAT_ROUTE -> bits or OPENAT0_BINDING
            else ->
                throw NativeRefusal(
                    LiveFailure(
                        dev.mazewall.platform.engine.LiveFailureStatus.Unsupported,
                        dev.mazewall.platform.engine.LiveFailureReason.RuntimeMismatch,
                    ),
                )
        }
    }

@MazewallInternal
public const val PROCESS_TUPLE_SIZE: Int = 3

@MazewallInternal
public const val COOKIE_INDEX: Int = 0

@MazewallInternal
public const val START_TICKS_INDEX: Int = 1

@MazewallInternal
public const val PID_INDEX: Int = 2

@MazewallInternal
public const val GENERATION_INDEX: Int = 0

@MazewallInternal
public const val CLASS_COUNT_INDEX: Int = 1

@MazewallInternal
public const val METHOD_COUNT_INDEX: Int = 2

@MazewallInternal
public const val ENROLLMENT_TOKEN_START: Int = 3

@MazewallInternal
public const val STATUS_OK: Int = 0

@MazewallInternal
public const val STATUS_ABSENT: Int = 1

@MazewallInternal
public const val STATUS_INCOMPLETE: Int = 2

@MazewallInternal
public const val STATUS_BUSY: Int = 3

@MazewallInternal
public const val STATUS_STALE: Int = 4

@MazewallInternal
public const val STATUS_UNSUPPORTED: Int = 5

@MazewallInternal
public const val STATUS_INVALID_ARGUMENT: Int = 6

@MazewallInternal
public const val STATUS_EXHAUSTED: Int = 7

@MazewallInternal
public const val STATUS_INTERNAL_FAILURE: Int = 8

@MazewallInternal
public const val MATCH_STATUS_UNAVAILABLE: Int = 0

@MazewallInternal
public const val MATCH_STATUS_MATCH: Int = 1

@MazewallInternal
public const val MATCH_STATUS_MALFORMED: Int = 2

@MazewallInternal
public const val REASON_NONE: Int = 0

@MazewallInternal
public const val REASON_NO_TASK: Int = 1

@MazewallInternal
public const val REASON_NO_ACTIVE_INVOCATION: Int = 2

@MazewallInternal
public const val REASON_CAPTURE_FAILED: Int = 3

@MazewallInternal
public const val REASON_OVERFLOW: Int = 4

@MazewallInternal
public const val REASON_UNKNOWN_METHOD: Int = 5

@MazewallInternal
public const val REASON_NESTED_OR_CALLBACK: Int = 6

@MazewallInternal
public const val REASON_SLOT_CONTENDED: Int = 7

@MazewallInternal
public const val REASON_IDENTITY_MISMATCH: Int = 8

@MazewallInternal
public const val REASON_GENERATION_INVALID: Int = 9

@MazewallInternal
public const val REASON_SHUTDOWN: Int = 10

@MazewallInternal
public const val REASON_MISSING_BINDING: Int = 11

@MazewallInternal
public const val REASON_RUNTIME_MISMATCH: Int = 12

@MazewallInternal
public const val REASON_ABI_MISMATCH: Int = 13

@MazewallInternal
public const val REASON_CAPACITY: Int = 14

@MazewallInternal
public const val REASON_ID_EXHAUSTED: Int = 15

@MazewallInternal
public const val REASON_MALFORMED: Int = 16

@MazewallInternal
public const val REASON_NATIVE_FAILURE: Int = 18

@MazewallInternal
public const val REASON_RETRANSFORM_UNAVAILABLE: Int = 19

@MazewallInternal
public const val REASON_INSTALLATION_REVOKED: Int = 20

@MazewallInternal
public const val REASON_NOT_PHYSICALLY_RETIRED: Int = 21

@MazewallInternal
public const val REASON_CLEANUP_PENDING: Int = 22

@MazewallInternal
public object LiveStackLayouts {
    public val request: StructLayout = MemoryLayout.structLayout(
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
    public val frame: StructLayout = MemoryLayout.structLayout(JAVA_LONG.withName("method_token"), JAVA_LONG.withName("location"))
    public val snapshot: StructLayout = MemoryLayout.structLayout(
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
    public val receipt: StructLayout = MemoryLayout.structLayout(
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
    public val info: StructLayout = MemoryLayout.structLayout(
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
    public val matchRequest: StructLayout = MemoryLayout.structLayout(
        request.withName("request"),
        JAVA_LONG.withName("expected_publication"),
        JAVA_INT.withName("kind"),
        JAVA_INT.withName("flags_bits"),
        JAVA_INT.withName("mode_bits"),
        JAVA_INT.withName("dirfd_bits"),
        JAVA_LONG.withName("path_bits"),
        JAVA_LONG.withName("reserved"),
        MemoryLayout.sequenceLayout(PATH_DIGEST_BYTES.toLong(), JAVA_BYTE).withName("path_sha256"),
    )
    private val rawMatchResult: StructLayout = MemoryLayout.structLayout(
        JAVA_INT.withName("abi_version"),
        JAVA_INT.withName("struct_bytes"),
        JAVA_INT.withName("status"),
        JAVA_INT.withName("reserved"),
    )
    public val matchResult: StructLayout = rawMatchResult.withByteAlignment(JAVA_LONG.byteAlignment())

    public val requestBytes: Int = request.byteSize().toInt()
    public val snapshotBytes: Int = snapshot.byteSize().toInt()
    public val receiptBytes: Int = receipt.byteSize().toInt()
    public val infoBytes: Int = info.byteSize().toInt()
    public val matchRequestBytes: Int = matchRequest.byteSize().toInt()
    public val matchResultBytes: Int = matchResult.byteSize().toInt()
    public val alignment: Long = info.byteAlignment()
    public val versionOffset: Long = info.byteOffset(groupElement("abi_version"))
    public val bytesOffset: Long = info.byteOffset(groupElement("struct_bytes"))
    public val statusOffset: Long = info.byteOffset(groupElement("status"))
    public val reasonOffset: Long = info.byteOffset(groupElement("reason"))
    public val payloadOffset: Long = info.byteOffset(groupElement("process_cookie"))

    public val requestVersion: Long = request.byteOffset(groupElement("abi_version"))
    public val requestSize: Long = request.byteOffset(groupElement("struct_bytes"))
    public val requestOperation: Long = request.byteOffset(groupElement("operation"))
    public val requestCookie: Long = request.byteOffset(groupElement("process_cookie"))
    public val requestStartTicks: Long = request.byteOffset(groupElement("process_start_ticks"))
    public val requestInstallation: Long = request.byteOffset(groupElement("installation_id"))
    public val requestWorker: Long = request.byteOffset(groupElement("worker_id"))
    public val requestTask: Long = request.byteOffset(groupElement("task_id"))
    public val requestGeneration: Long = request.byteOffset(groupElement("code_generation"))
    public val requestInvocation: Long = request.byteOffset(groupElement("invocation_id"))
    public val requestPid: Long = request.byteOffset(groupElement("tgid"))
    public val requestTid: Long = request.byteOffset(groupElement("tid"))
    public val requestCapacity: Long = request.byteOffset(groupElement("worker_capacity"))

    public val snapshotCookie: Long = snapshot.byteOffset(groupElement("process_cookie"))
    public val snapshotStartTicks: Long = snapshot.byteOffset(groupElement("process_start_ticks"))
    public val snapshotInstallation: Long = snapshot.byteOffset(groupElement("installation_id"))
    public val snapshotWorker: Long = snapshot.byteOffset(groupElement("worker_id"))
    public val snapshotTask: Long = snapshot.byteOffset(groupElement("task_id"))
    public val snapshotGeneration: Long = snapshot.byteOffset(groupElement("code_generation"))
    public val snapshotInvocation: Long = snapshot.byteOffset(groupElement("invocation_id"))
    public val snapshotParent: Long = snapshot.byteOffset(groupElement("parent_invocation_id"))
    public val snapshotPublication: Long = snapshot.byteOffset(groupElement("publication_id"))
    public val snapshotPid: Long = snapshot.byteOffset(groupElement("tgid"))
    public val snapshotTid: Long = snapshot.byteOffset(groupElement("tid"))
    public val snapshotBinding: Long = snapshot.byteOffset(groupElement("binding"))
    public val snapshotCount: Long = snapshot.byteOffset(groupElement("frame_count"))
    public val snapshotFrames: Long = snapshot.byteOffset(groupElement("frames"))
    public val frameStride: Long = frame.byteSize()
    public val frameToken: Long = frame.byteOffset(groupElement("method_token"))
    public val frameLocation: Long = frame.byteOffset(groupElement("location"))

    public val receiptCookie: Long = receipt.byteOffset(groupElement("process_cookie"))
    public val receiptStartTicks: Long = receipt.byteOffset(groupElement("process_start_ticks"))
    public val receiptInstallation: Long = receipt.byteOffset(groupElement("installation_id"))
    public val receiptWorker: Long = receipt.byteOffset(groupElement("worker_id"))
    public val receiptTask: Long = receipt.byteOffset(groupElement("task_id"))
    public val receiptGeneration: Long = receipt.byteOffset(groupElement("code_generation"))
    public val receiptInvocation: Long = receipt.byteOffset(groupElement("invocation_id"))
    public val receiptPid: Long = receipt.byteOffset(groupElement("tgid"))
    public val receiptTid: Long = receipt.byteOffset(groupElement("tid"))
    public val receiptCapacity: Long = receipt.byteOffset(groupElement("worker_capacity"))
    public val receiptSlots: Long = receipt.byteOffset(groupElement("allocated_slots"))

    public val infoCookie: Long = info.byteOffset(groupElement("process_cookie"))
    public val infoStartTicks: Long = info.byteOffset(groupElement("process_start_ticks"))
    public val infoPid: Long = info.byteOffset(groupElement("tgid"))
    public val infoArch: Long = info.byteOffset(groupElement("arch"))
    public val infoWorkers: Long = info.byteOffset(groupElement("max_workers"))
    public val infoClasses: Long = info.byteOffset(groupElement("max_classes"))
    public val infoMethods: Long = info.byteOffset(groupElement("max_methods"))
    public val infoFrames: Long = info.byteOffset(groupElement("max_frames"))
    public val infoBindings: Long = info.byteOffset(groupElement("binding_mask"))
    public val infoReserved: Long = info.byteOffset(groupElement("reserved"))

    public val matchRequestExpectedPublication: Long = matchRequest.byteOffset(groupElement("expected_publication"))
    public val matchRequestKind: Long = matchRequest.byteOffset(groupElement("kind"))
    public val matchRequestFlagsBits: Long = matchRequest.byteOffset(groupElement("flags_bits"))
    public val matchRequestModeBits: Long = matchRequest.byteOffset(groupElement("mode_bits"))
    public val matchRequestDirfdBits: Long = matchRequest.byteOffset(groupElement("dirfd_bits"))
    public val matchRequestPathBits: Long = matchRequest.byteOffset(groupElement("path_bits"))
    public val matchRequestReserved: Long = matchRequest.byteOffset(groupElement("reserved"))
    public val matchRequestPathSha256: Long = matchRequest.byteOffset(groupElement("path_sha256"))
    public val matchResultReserved: Long = matchResult.byteOffset(groupElement("reserved"))
}

@MazewallInternal
public enum class LiveStackOperation(
    public val wire: Int,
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

@MazewallInternal
public data class LiveReceipt(
    val installation: Long,
    val worker: Long,
    val task: Long,
)

@MazewallInternal
public class MalformedResult(
    message: String = "Malformed live native result",
) : IllegalStateException(message)

@MazewallInternal
public class NativeRefusal(
    public val failure: LiveFailure,
) : RuntimeException()
