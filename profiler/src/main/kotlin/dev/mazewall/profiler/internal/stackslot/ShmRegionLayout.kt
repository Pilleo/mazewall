package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.engine.mapMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import java.io.IOException

/**
 * Immutable layout constants for Architecture B ABI v4 (`mw_stack_shm_header_v4`).
 *
 * Every offset and size matches the `static_assert` checks in `profiler/native/include/stack_slot_abi.h`.
 * The supervisor never trusts offsets or sizes read back from writable shared memory after spawn;
 * it validates exact equality against these constants once after `ready == 1`.
 */
internal object ShmRegionLayout {
    const val MAGIC: Int = 0x4D575353
    const val VERSION: Int = 4
    const val PAGE_SIZE: Long = 4096L

    const val MAX_SLOTS: Int = 4096
    const val MAX_DICT_ENTRIES: Int = 65536
    const val MAX_DICT_STRING_BYTES: Long = 16L * 1024L * 1024L
    const val MAX_DICT_STRING_SLICE_BYTES: Int = 4096

    const val SLOT_STRIDE: Int = 1088
    const val DICT_ENTRY_STRIDE: Int = 24
    const val DICT_HEADER_BYTES: Int = 24

    // Exact page-aligned offsets (must match stack_slot_abi.h static_asserts).
    const val HEADER_OFF: Long = 0L
    const val TIDS_DIR_OFF: Long = 4096L
    const val SLOTS_OFF: Long = 24576L
    const val DICT_HDR_OFF: Long = 4_481_024L
    const val DICT_ENTRIES_OFF: Long = 4_485_120L
    const val DICT_STRINGS_OFF: Long = 6_057_984L
    const val TOTAL_BYTES: Long = 22_835_200L

    // Header cacheline 0 (bytes 0..63): immutable layout written before ready=1.
    const val HDR_MAGIC_OFF: Long = 0L
    const val HDR_VERSION_OFF: Long = 4L
    const val HDR_TOTAL_BYTES_OFF: Long = 8L
    const val HDR_MAX_SLOTS_OFF: Long = 16L
    const val HDR_MAX_DICT_ENTRIES_OFF: Long = 20L
    const val HDR_MAX_DICT_STRING_BYTES_OFF: Long = 24L
    const val HDR_TIDS_DIR_OFF: Long = 28L
    const val HDR_SLOTS_OFF: Long = 32L
    const val HDR_DICT_HDR_OFF: Long = 36L
    const val HDR_DICT_ENTRIES_OFF: Long = 40L
    const val HDR_DICT_STRINGS_OFF: Long = 44L
    const val HDR_SLOT_STRIDE_OFF: Long = 48L
    const val HDR_DICT_ENTRY_STRIDE_OFF: Long = 52L
    const val HDR_RESERVED0_OFF: Long = 56L

    // Header cacheline 1 (bytes 64..127): tracee-written runtime fields.
    const val HDR_PID_OFF: Long = 64L
    const val HDR_READY_OFF: Long = 68L
    const val HDR_GENERATION_OFF: Long = 72L

    const val REQUIRED_SEALS: Int =
        NativeConstants.F_SEAL_SHRINK or NativeConstants.F_SEAL_GROW or NativeConstants.F_SEAL_SEAL

    /** Returns `null` if the ABI v4 header matches [ShmRegionLayout] exactly, or an error reason. */
    fun validateHeader(
        seg: ManagedSegment,
        expectedPid: Int?,
    ): String? {
        val pid = if (seg.byteSize() == TOTAL_BYTES) seg.readInt(HDR_PID_OFF) else -1
        return when {
            seg.byteSize() != TOTAL_BYTES -> "shm_size_mismatch:expected=$TOTAL_BYTES,actual=${seg.byteSize()}"
            seg.readIntAcquire(HDR_READY_OFF) != 1 -> "shm_not_ready:${seg.readIntAcquire(HDR_READY_OFF)}"
            !layoutMatchesImmutable(seg) -> "shm_invalid_header_layout"
            pid <= 0 -> "shm_invalid_pid:$pid"
            expectedPid != null && pid != expectedPid -> "shm_pid_mismatch:expected=$expectedPid,actual=$pid"
            else -> null
        }
    }

    private fun layoutMatchesImmutable(seg: ManagedSegment): Boolean =
        seg.readInt(HDR_MAGIC_OFF) == MAGIC &&
            seg.readInt(HDR_VERSION_OFF) == VERSION &&
            seg.readLong(HDR_TOTAL_BYTES_OFF) == TOTAL_BYTES &&
            seg.readInt(HDR_MAX_SLOTS_OFF) == MAX_SLOTS &&
            seg.readInt(HDR_MAX_DICT_ENTRIES_OFF) == MAX_DICT_ENTRIES &&
            seg.readInt(HDR_MAX_DICT_STRING_BYTES_OFF).toLong() == MAX_DICT_STRING_BYTES &&
            offsetsMatchImmutable(seg)

    private fun offsetsMatchImmutable(seg: ManagedSegment): Boolean =
        seg.readInt(HDR_TIDS_DIR_OFF).toLong() == TIDS_DIR_OFF &&
            seg.readInt(HDR_SLOTS_OFF).toLong() == SLOTS_OFF &&
            seg.readInt(HDR_DICT_HDR_OFF).toLong() == DICT_HDR_OFF &&
            seg.readInt(HDR_DICT_ENTRIES_OFF).toLong() == DICT_ENTRIES_OFF &&
            seg.readInt(HDR_DICT_STRINGS_OFF).toLong() == DICT_STRINGS_OFF &&
            seg.readInt(HDR_SLOT_STRIDE_OFF) == SLOT_STRIDE &&
            seg.readInt(HDR_DICT_ENTRY_STRIDE_OFF) == DICT_ENTRY_STRIDE &&
            seg.readLong(HDR_RESERVED0_OFF) == 0L
}

/**
 * Owns one supervisor-created, sealed ABI v4 `memfd` and its read-only `MAP_SHARED` [NativeMapping].
 *
 * Fail-closed: any failure in `memfd_create`, `ftruncate`, sealing, seal verification, or `mmap`
 * closes acquired resources and throws [IOException] (never silently downgrading to ABI v3).
 */
internal class StackSlotShmSession private constructor(
    private val engine: NativeEngine,
    memfd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
    val mapping: NativeMapping,
) : AutoCloseable {
    private var memfd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>? = memfd

    fun fdForSpawn(): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> = checkNotNull(memfd) { "StackSlotShmSession memfd already closed" }

    fun closeMemfd() {
        val current = memfd ?: return
        memfd = null
        if (current.isLiveForIo()) {
            current.close(engine.fileSystem)
        }
    }

    fun closeMapping() {
        try {
            mapping.close()
        } catch (_: IllegalStateException) {
            // Mapping may already have been closed during teardown.
        }
    }

    override fun close() {
        closeMemfd()
        closeMapping()
    }

    companion object {
        private const val MEMFD_NAME = "mazewall-stack-slot-v4"
        private const val HEX_RADIX = 16

        @Throws(IOException::class)
        fun create(engine: NativeEngine): StackSlotShmSession {
            val createFlags =
                NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
            val fd =
                engine.fileSystem
                    .memfdCreate(MEMFD_NAME, createFlags)
                    .getFdOrThrow("memfd_create($MEMFD_NAME)", FileDescriptorRole.Generic)
            var transferred = false
            try {
                val _ = requireOk(engine.fileSystem.ftruncate(fd, ShmRegionLayout.TOTAL_BYTES), "ftruncate(memfd)")
                val _ = requireOk(engine.fileSystem.fcntlAddSeals(fd, ShmRegionLayout.REQUIRED_SEALS), "fcntl(F_ADD_SEALS) on memfd")
                val appliedSeals = requireOk(engine.fileSystem.fcntlGetSeals(fd), "fcntl(F_GET_SEALS) on memfd").toInt()
                if ((appliedSeals and ShmRegionLayout.REQUIRED_SEALS) != ShmRegionLayout.REQUIRED_SEALS) {
                    throw IOException(
                        "memfd seal verification failed: required=0x${ShmRegionLayout.REQUIRED_SEALS.toString(HEX_RADIX)}, " +
                            "actual=0x${appliedSeals.toString(HEX_RADIX)}",
                    )
                }
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Ownership transfers to StackSlotShmSession and is closed in closeMapping().
                @Suppress("MissingUseCall")
                val mapping =
                    engine.mapMemory(
                        length = ShmRegionLayout.TOTAL_BYTES,
                        prot = MmapProt(NativeConstants.PROT_READ),
                        flags = MmapFlags(NativeConstants.MAP_SHARED),
                        fd = fd,
                        offset = 0L,
                    )
                transferred = true
                return StackSlotShmSession(engine, fd, mapping)
            } finally {
                if (!transferred && fd.isLiveForIo()) {
                    fd.close(engine.fileSystem)
                }
            }
        }

        private fun requireOk(
            result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
            operation: String,
        ): Long =
            when (result) {
                is LinuxNative.SyscallResult.Success -> result.value
                is LinuxNative.SyscallResult.Error -> throw IOException("$operation failed: errno=${result.errno}")
            }
    }
}
