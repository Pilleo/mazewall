package io.mazewall.profiler.internal.stackslot

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.internal.engine.ProfilerMemoryReader
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Unprivileged, read-only reader for the Architecture B JVMTI seqlock TLS slot table
 * defined in `profiler/native/include/stack_slot_abi.h` (ABI v2).
 *
 * Security invariants:
 * - Opens `bootstrap.mwss` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies via
 *   `fstat(fd)` that it is a regular file owned by `geteuid()` with mode `0600` (no group/other bits)
 *   and exact size [BOOTSTRAP_BYTES].
 * - Binds to the launched target PID and `/proc/<pid>/stat` starttime incarnation ticks; refuses
 *   mismatched PIDs or PID-reuse races, and returns [StackSlotReadResult.Unknown] for forked/exec'd
 *   children whose TID is not in `/proc/<targetPid>/task/`.
 * - Enforces alignment, positive canonical userspace bounds (overflow-checked), and non-overlapping
 *   `[slots, dict]` regions before any `process_vm_readv`.
 * - Bounded `process_vm_readv` reads only; wraps native read exceptions into [StackSlotReadResult.TornOrUnavailable].
 * - Single seqlock retry; torn/odd/corrupt/truncated/overflowed reads fail closed.
 * - Rejects empty dictionary strings or ASCII control characters (`< 0x20` or `0x7F`).
 * - Commits cache entries only after successful decode/post-read validation.
 * - Virtual threads (`MW_SLOT_FLAG_VIRTUAL_THREAD`) return [StackSlotReadResult.VirtualThreadUnsupported]
 *   with zero carrier stack frames (`ADR-003`).
 */
internal class JvmtiStackSlotReader internal constructor(
    private val bootstrapPath: Path,
    private val memoryReader: ProfilerMemoryReader,
    private val nativeEngine: NativeEngine? = null,
    private val arch: Arch = Arch.current(),
    private val bootstrapBytesProvider: (() -> BootstrapReadOutcome)? = null,
    private val starttimeProvider: (Int) -> Long? = ::readProcStarttimeTicks,
    private val taskExistsProvider: (Int, Int) -> Boolean = ::procTaskExists,
) {
    internal sealed interface BootstrapReadOutcome {
        data class Bytes(
            val data: ByteArray,
        ) : BootstrapReadOutcome

        data class Rejected(
            val reason: String,
        ) : BootstrapReadOutcome
    }

    private sealed interface VmReadOutcome {
        data class Data(
            val bytes: ByteArray,
        ) : VmReadOutcome

        data object Unavailable : VmReadOutcome

        data class Failed(
            val reason: String,
        ) : VmReadOutcome
    }

    private data class BootstrapHeader(
        val pid: Int,
        val maxSlots: Int,
        val slotsAddr: Long,
        val dictAddr: Long,
        val slotStride: Int,
        val dictBytes: Int,
        val generation: Long,
    )

    private data class DictEntry(
        val owner: String,
        val name: String,
        val descriptor: String,
    )

    private sealed interface DictResolveOutcome {
        data class Found(
            val entry: DictEntry,
        ) : DictResolveOutcome

        data class Failed(
            val reason: String,
        ) : DictResolveOutcome
    }

    private sealed interface SlotLookupOutcome {
        data class Found(
            val index: Int,
            val bytes: ByteArray,
        ) : SlotLookupOutcome

        data object NotFound : SlotLookupOutcome

        data class Failed(
            val reason: String,
        ) : SlotLookupOutcome
    }

    @Volatile
    private var boundTargetPid: Int? = null

    @Volatile
    private var boundStarttimeTicks: Long? = null

    private var bootstrap: BootstrapHeader? = null
    private val slotIndexByTid = HashMap<Int, Int>()
    private val dictCache = HashMap<Int, DictEntry>()

    constructor(
        bootstrapPath: Path,
        memoryReader: ProfilerMemoryReader,
        nativeEngine: NativeEngine,
    ) : this(
        bootstrapPath = bootstrapPath,
        memoryReader = memoryReader,
        nativeEngine = nativeEngine,
        arch = Arch.current(),
    )

    /** Binds this reader to the launched target JVM process identity and optional start-time ticks. */
    fun bindTargetProcess(
        targetPid: Int,
        expectedStarttimeTicks: Long?,
    ) {
        require(targetPid > 0) { "targetPid must be positive: $targetPid" }
        boundTargetPid = targetPid
        boundStarttimeTicks = expectedStarttimeTicks
    }

    context(arena: NativeArena)
    fun read(tid: Tid): StackSlotReadResult {
        val targetPid = boundTargetPid
        if (targetPid != null && !taskExistsProvider(targetPid, tid.value)) {
            return StackSlotReadResult.Unknown
        }
        if (!verifyBoundStarttime()) {
            return StackSlotReadResult.TornOrUnavailable("target_pid_incarnation_mismatch")
        }
        val header =
            bootstrap
                ?: when (val loaded = loadBootstrap()) {
                    is BootstrapLoadOutcome.Loaded -> loaded.header
                    is BootstrapLoadOutcome.Rejected -> return StackSlotReadResult.TornOrUnavailable(loaded.reason)
                }
        return when (val lookup = findSlotForTid(tid, header)) {
            SlotLookupOutcome.NotFound -> StackSlotReadResult.Unknown
            is SlotLookupOutcome.Failed -> StackSlotReadResult.TornOrUnavailable(lookup.reason)
            is SlotLookupOutcome.Found -> readAndDecodeSlot(tid, header, lookup.index, lookup.bytes)
        }
    }

    /** Reads monotonic saturation counters from `mw_stack_dict_v1` header once at session finish. */
    context(arena: NativeArena)
    fun readSaturationStats(tid: Tid): StackSlotSaturationStats? {
        val header = bootstrap ?: return null
        val dictHeader =
            when (val read = safeReadBytes(tid, header.dictAddr, DICT_HEADER_BYTES)) {
                is VmReadOutcome.Data -> read.bytes.takeIf { it.size == DICT_HEADER_BYTES } ?: return null
                VmReadOutcome.Unavailable, is VmReadOutcome.Failed -> return null
            }
        val buf = ByteBuffer.wrap(dictHeader).order(ByteOrder.LITTLE_ENDIAN)
        return StackSlotSaturationStats(
            slotOverflows = buf.getInt(DICT_SLOT_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictEntryOverflows = buf.getInt(DICT_ENTRY_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictStringOverflows = buf.getInt(DICT_STRING_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            truncatedFrames = buf.getInt(DICT_TRUNCATED_FRAME_OFFSET).toLong() and UINT32_MASK,
        )
    }

    private sealed interface BootstrapLoadOutcome {
        data class Loaded(
            val header: BootstrapHeader,
        ) : BootstrapLoadOutcome

        data class Rejected(
            val reason: String,
        ) : BootstrapLoadOutcome
    }

    private fun verifyBoundStarttime(): Boolean {
        val targetPid = boundTargetPid ?: return true
        val expected = boundStarttimeTicks ?: return true
        val current = starttimeProvider(targetPid) ?: return false
        return current == expected
    }

    private fun loadBootstrap(): BootstrapLoadOutcome {
        val readOutcome =
            bootstrapBytesProvider?.invoke()
                ?: readBootstrapViaNativeEngine()
        val bytes =
            when (readOutcome) {
                is BootstrapReadOutcome.Bytes -> readOutcome.data
                is BootstrapReadOutcome.Rejected -> return BootstrapLoadOutcome.Rejected(readOutcome.reason)
            }
        val parsed =
            parseBootstrap(bytes)
                ?: return BootstrapLoadOutcome.Rejected("bootstrap_invalid_header")
        val targetPid = boundTargetPid
        if (targetPid != null && parsed.pid != targetPid) {
            return BootstrapLoadOutcome.Rejected("bootstrap_pid_mismatch:expected=$targetPid,actual=${parsed.pid}")
        }
        if (!verifyBoundStarttime()) {
            return BootstrapLoadOutcome.Rejected("target_pid_incarnation_mismatch")
        }
        bootstrap = parsed
        return BootstrapLoadOutcome.Loaded(parsed)
    }

    private fun readBootstrapViaNativeEngine(): BootstrapReadOutcome {
        val engine = nativeEngine ?: return BootstrapReadOutcome.Rejected("bootstrap_engine_unavailable")
        val flags =
            NativeConstants.O_RDONLY or
                NativeConstants.O_NOFOLLOW or
                NativeConstants.O_NONBLOCK.toInt() or
                NativeConstants.O_CLOEXEC
        return NativeArena.ofConfined().use { arena ->
            val pathSeg = arena.allocateFrom(bootstrapPath.toString())
            val fd =
                try {
                    engine.fileSystem
                        .open(pathSeg, OpenFlags(flags), 0)
                        .getFdOrThrow("open(bootstrap.mwss)", FileDescriptorRole.Generic)
                } catch (ex: NativeSyscallException) {
                    return@use BootstrapReadOutcome.Rejected("bootstrap_open_failed:errno=${ex.errno}")
                }
            try {
                readAndValidateBootstrapFd(engine, fd, arena)
            } finally {
                if (fd.isLiveForIo()) {
                    fd.close(engine.fileSystem)
                }
            }
        }
    }

    private fun readAndValidateBootstrapFd(
        engine: NativeEngine,
        fd: io.mazewall.platform.fd.FileDescriptor<
            FileDescriptorRole.Generic,
            io.mazewall.platform.fd.FdState.Open,
            io.mazewall.platform.fd.FdOwnership.Owned,
        >,
        arena: NativeArena,
    ): BootstrapReadOutcome {
        val statBuf = arena.allocate(Layouts.STAT_SIZE, Long.SIZE_BYTES.toLong())
        val fstatRes = engine.fileSystem.fstat(fd, statBuf)
        if (fstatRes !is LinuxNative.SyscallResult.Success) {
            val errno = (fstatRes as LinuxNative.SyscallResult.Error).errno
            return BootstrapReadOutcome.Rejected("bootstrap_fstat_failed:errno=$errno")
        }
        val statError = validateBootstrapStat(engine, statBuf)
        if (statError != null) return BootstrapReadOutcome.Rejected(statError)
        return readExactBytesFromFd(engine, fd, arena)
    }

    private fun validateBootstrapStat(
        engine: NativeEngine,
        statBuf: ManagedSegment,
    ): String? {
        val stMode = statBuf.readInt(Layouts.STAT_MODE_OFFSET)
        val stUid = statBuf.readInt(statUidOffsetFor(arch)).toLong() and UINT32_MASK
        val stSize = statBuf.readLong(Layouts.STAT_SIZE_OFFSET)
        val euidRes = engine.raw.syscall(arch[Syscall.GETEUID].toLong())
        if (euidRes !is LinuxNative.SyscallResult.Success) {
            return "bootstrap_geteuid_failed"
        }
        return when {
            (stMode and NativeConstants.S_IFMT) != NativeConstants.S_IFREG -> "bootstrap_not_regular_file"
            stUid != euidRes.value -> "bootstrap_owner_mismatch:uid=$stUid,euid=${euidRes.value}"
            (stMode and GROUP_OTHER_PERM_MASK) != 0 -> "bootstrap_insecure_mode:0${(stMode and PERM_BITS_MASK).toString(OCTAL_RADIX)}"
            stSize != BOOTSTRAP_BYTES.toLong() -> "bootstrap_invalid_size:$stSize"
            else -> null
        }
    }

    private fun readExactBytesFromFd(
        engine: NativeEngine,
        fd: io.mazewall.platform.fd.FileDescriptor<
            FileDescriptorRole.Generic,
            io.mazewall.platform.fd.FdState.Open,
            io.mazewall.platform.fd.FdOwnership.Owned,
        >,
        arena: NativeArena,
    ): BootstrapReadOutcome {
        val buf = ByteArray(BOOTSTRAP_BYTES)
        val scratch = arena.allocate(BOOTSTRAP_BYTES.toLong() + 1L, Long.SIZE_BYTES.toLong())
        var offset = 0
        while (offset < BOOTSTRAP_BYTES) {
            val remaining = (BOOTSTRAP_BYTES - offset).toLong()
            when (val res = engine.memory.read(fd, scratch, remaining)) {
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    return BootstrapReadOutcome.Rejected("bootstrap_read_failed:errno=${res.errno}")
                }
                is LinuxNative.SyscallResult.Success -> {
                    val count = res.value.toInt()
                    if (count <= 0) return BootstrapReadOutcome.Rejected("bootstrap_short_read:$offset")
                    ManagedSegment.copy(scratch, 0L, buf, offset, count)
                    offset += count
                }
            }
        }
        return when (val extra = engine.memory.read(fd, scratch, 1L)) {
            is LinuxNative.SyscallResult.Success ->
                if (extra.value == 0L) {
                    BootstrapReadOutcome.Bytes(buf)
                } else {
                    BootstrapReadOutcome.Rejected("bootstrap_trailing_bytes")
                }
            is LinuxNative.SyscallResult.Error ->
                BootstrapReadOutcome.Rejected("bootstrap_eof_check_failed:errno=${extra.errno}")
        }
    }

    context(arena: NativeArena)
    private fun safeReadBytes(
        tid: Tid,
        remoteAddr: Long,
        len: Int,
    ): VmReadOutcome =
        try {
            val bytes = memoryReader.readBytes(tid, remoteAddr, len)
            if (bytes == null) VmReadOutcome.Unavailable else VmReadOutcome.Data(bytes)
        } catch (ex: NativeSyscallException) {
            VmReadOutcome.Failed("vm_read_failed: ${ex.message ?: ex.errno}")
        } catch (ex: IllegalStateException) {
            VmReadOutcome.Failed("vm_read_failed: ${ex.message ?: "IllegalStateException"}")
        }

    context(arena: NativeArena)
    private fun findSlotForTid(
        tid: Tid,
        header: BootstrapHeader,
    ): SlotLookupOutcome {
        val cachedIndex = slotIndexByTid[tid.value]
        if (cachedIndex != null) {
            val slotAddr = slotAddress(header, cachedIndex)
            when (val read = safeReadBytes(tid, slotAddr, SLOT_BYTES)) {
                is VmReadOutcome.Failed -> return SlotLookupOutcome.Failed(read.reason)
                is VmReadOutcome.Data ->
                    if (read.bytes.size == SLOT_BYTES) {
                        val slotTid = ByteBuffer.wrap(read.bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(SLOT_TID_OFFSET)
                        if (slotTid == tid.value) return SlotLookupOutcome.Found(cachedIndex, read.bytes)
                    }
                VmReadOutcome.Unavailable -> Unit
            }
            slotIndexByTid.remove(tid.value)
        }
        for (index in 0 until header.maxSlots) {
            val slotAddr = slotAddress(header, index)
            val tidBytes =
                when (val read = safeReadBytes(tid, slotAddr + SLOT_TID_OFFSET, Int.SIZE_BYTES)) {
                    is VmReadOutcome.Failed -> return SlotLookupOutcome.Failed(read.reason)
                    VmReadOutcome.Unavailable -> continue
                    is VmReadOutcome.Data -> read.bytes.takeIf { it.size == Int.SIZE_BYTES } ?: continue
                }
            val slotTid = ByteBuffer.wrap(tidBytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0)
            if (slotTid == tid.value) {
                return when (val fullRead = safeReadBytes(tid, slotAddr, SLOT_BYTES)) {
                    is VmReadOutcome.Failed -> SlotLookupOutcome.Failed(fullRead.reason)
                    VmReadOutcome.Unavailable -> SlotLookupOutcome.Failed("slot read failed")
                    is VmReadOutcome.Data ->
                        if (fullRead.bytes.size == SLOT_BYTES) {
                            SlotLookupOutcome.Found(index, fullRead.bytes)
                        } else {
                            SlotLookupOutcome.Failed("slot read truncated")
                        }
                }
            }
        }
        return SlotLookupOutcome.NotFound
    }

    context(arena: NativeArena)
    private fun readAndDecodeSlot(
        tid: Tid,
        header: BootstrapHeader,
        slotIndex: Int,
        initialBytes: ByteArray,
    ): StackSlotReadResult {
        val slotAddr = slotAddress(header, slotIndex)
        var attemptBytes: ByteArray? = initialBytes
        var outcome: StackSlotReadResult? = null
        repeat(MAX_SEQLOCK_RETRIES + 1) {
            if (outcome != null) return@repeat
            val bytes =
                attemptBytes
                    ?: when (val read = safeReadBytes(tid, slotAddr, SLOT_BYTES)) {
                        is VmReadOutcome.Failed -> {
                            outcome = StackSlotReadResult.TornOrUnavailable(read.reason)
                            return@repeat
                        }
                        VmReadOutcome.Unavailable -> null
                        is VmReadOutcome.Data -> read.bytes
                    }
            outcome = attemptReadSlot(tid, header, slotIndex, slotAddr, bytes)
            if (outcome == null) {
                attemptBytes = null
            }
        }
        return outcome ?: StackSlotReadResult.TornOrUnavailable("seqlock torn after retry")
    }

    context(arena: NativeArena)
    private fun attemptReadSlot(
        tid: Tid,
        header: BootstrapHeader,
        slotIndex: Int,
        slotAddr: Long,
        bytes: ByteArray?,
    ): StackSlotReadResult? {
        if (bytes == null || bytes.size != SLOT_BYTES) {
            return StackSlotReadResult.TornOrUnavailable("slot read failed")
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val seq1 = buf.getLong(SLOT_SEQ_OFFSET)
        val slotTid = buf.getInt(SLOT_TID_OFFSET)
        return when {
            slotTid != tid.value -> {
                slotIndexByTid.remove(tid.value)
                StackSlotReadResult.Unknown
            }
            (seq1 and 1L) != 0L -> null
            else -> confirmSeqlockAndDecode(tid, header, slotIndex, slotAddr, seq1, buf)
        }
    }

    context(arena: NativeArena)
    private fun confirmSeqlockAndDecode(
        tid: Tid,
        header: BootstrapHeader,
        slotIndex: Int,
        slotAddr: Long,
        seq1: Long,
        buf: ByteBuffer,
    ): StackSlotReadResult? {
        val seq2Bytes =
            when (val read = safeReadBytes(tid, slotAddr + SLOT_SEQ_OFFSET, Long.SIZE_BYTES)) {
                is VmReadOutcome.Failed -> return StackSlotReadResult.TornOrUnavailable(read.reason)
                VmReadOutcome.Unavailable -> return StackSlotReadResult.TornOrUnavailable("seqlock confirm read failed")
                is VmReadOutcome.Data -> read.bytes
            }
        if (seq2Bytes.size != Long.SIZE_BYTES) {
            return StackSlotReadResult.TornOrUnavailable("seqlock confirm read failed")
        }
        val seq2 = ByteBuffer.wrap(seq2Bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
        if (seq1 != seq2) return null
        val decoded = decodeStableSlot(tid, header, buf)
        if (decoded is StackSlotReadResult.Captured || decoded is StackSlotReadResult.VirtualThreadUnsupported) {
            slotIndexByTid[tid.value] = slotIndex
        }
        return decoded
    }

    context(arena: NativeArena)
    private fun decodeStableSlot(
        tid: Tid,
        header: BootstrapHeader,
        buf: ByteBuffer,
    ): StackSlotReadResult {
        val flags = buf.getInt(SLOT_FLAGS_OFFSET)
        val depth = buf.getInt(SLOT_DEPTH_OFFSET)
        val bindingKind = SlotBindingKind.fromRaw(buf.getInt(SLOT_BINDING_KIND_OFFSET))
        val primaryOperand = buf.getLong(SLOT_PRIMARY_OPERAND_OFFSET)
        val rejectFlags =
            MW_SLOT_FLAG_CAPTURE_FAILED or
                MW_SLOT_FLAG_GENERATION_INVALID or
                MW_SLOT_FLAG_TRUNCATED or
                MW_SLOT_FLAG_DICT_OVERFLOW
        return when {
            (flags and MW_SLOT_FLAG_ACTIVE) == 0 -> StackSlotReadResult.Unknown
            (flags and MW_SLOT_FLAG_VIRTUAL_THREAD) != 0 -> StackSlotReadResult.VirtualThreadUnsupported
            (flags and rejectFlags) != 0 ->
                StackSlotReadResult.TornOrUnavailable("slot flags=0x${flags.toUInt().toString(HEX_RADIX)}")
            depth < 0 || depth > MAX_FRAMES -> StackSlotReadResult.TornOrUnavailable("invalid depth=$depth")
            else ->
                decodeFrames(
                    tid = tid,
                    header = header,
                    buf = buf,
                    depth = depth,
                    invocationId = buf.getLong(SLOT_INVOCATION_ID_OFFSET),
                    bindingKind = bindingKind,
                    primaryOperand = primaryOperand,
                )
        }
    }

    context(arena: NativeArena)
    private fun decodeFrames(
        tid: Tid,
        header: BootstrapHeader,
        buf: ByteBuffer,
        depth: Int,
        invocationId: Long,
        bindingKind: SlotBindingKind,
        primaryOperand: Long,
    ): StackSlotReadResult {
        val frames = ArrayList<StackSlotFrame>(depth)
        val pendingDictEntries = ArrayList<Pair<Int, DictEntry>>()
        for (i in 0 until depth) {
            val frameOffset = SLOT_FRAMES_OFFSET + i * FRAME_BYTES
            val methodEntryId = buf.getInt(frameOffset)
            val bci = buf.getInt(frameOffset + Int.SIZE_BYTES)
            val dictEntry =
                when (val resolved = resolveDictEntry(tid, header, methodEntryId)) {
                    is DictResolveOutcome.Failed -> return StackSlotReadResult.TornOrUnavailable(resolved.reason)
                    is DictResolveOutcome.Found -> resolved.entry
                }
            if (!dictCache.containsKey(methodEntryId)) {
                pendingDictEntries.add(methodEntryId to dictEntry)
            }
            frames.add(
                StackSlotFrame(
                    owner = normalizeOwnerClassName(dictEntry.owner),
                    name = dictEntry.name,
                    descriptor = dictEntry.descriptor,
                    bci = bci,
                ),
            )
        }
        // Commit dictionary cache updates only after all frames decode cleanly.
        for ((id, entry) in pendingDictEntries) {
            dictCache[id] = entry
        }
        return StackSlotReadResult.Captured(
            frames = frames,
            invocationId = invocationId,
            bindingKind = bindingKind,
            primaryOperand = primaryOperand,
        )
    }

    context(arena: NativeArena)
    private fun resolveDictEntry(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): DictResolveOutcome {
        if (methodEntryId < 0 || methodEntryId >= MAX_DICT_ENTRIES) {
            return DictResolveOutcome.Failed("dictionary entry unavailable for id=$methodEntryId")
        }
        dictCache[methodEntryId]?.let { return DictResolveOutcome.Found(it) }
        return loadDictEntry(tid, header, methodEntryId)
    }

    context(arena: NativeArena)
    private fun loadDictEntry(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): DictResolveOutcome {
        val stringBytesUsed =
            when (val read = readValidDictStringBound(tid, header, methodEntryId)) {
                is BoundReadOutcome.Failed -> return DictResolveOutcome.Failed(read.reason)
                is BoundReadOutcome.Valid -> read.bytesUsed
            }
        val entryAddr = header.dictAddr + DICT_ENTRIES_OFFSET + methodEntryId.toLong() * DICT_ENTRY_BYTES
        val entryBytes =
            when (val read = safeReadBytes(tid, entryAddr, DICT_ENTRY_BYTES)) {
                is VmReadOutcome.Failed -> return DictResolveOutcome.Failed(read.reason)
                VmReadOutcome.Unavailable -> return DictResolveOutcome.Failed("dictionary entry unavailable for id=$methodEntryId")
                is VmReadOutcome.Data ->
                    read.bytes.takeIf { it.size == DICT_ENTRY_BYTES }
                        ?: return DictResolveOutcome.Failed("dictionary entry truncated for id=$methodEntryId")
            }
        return decodeDictEntry(tid, header.dictAddr, entryBytes, stringBytesUsed)
    }

    private sealed interface BoundReadOutcome {
        data class Valid(
            val bytesUsed: Long,
        ) : BoundReadOutcome

        data class Failed(
            val reason: String,
        ) : BoundReadOutcome
    }

    context(arena: NativeArena)
    private fun readValidDictStringBound(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): BoundReadOutcome {
        val dictHeader =
            when (val read = safeReadBytes(tid, header.dictAddr, DICT_HEADER_BYTES)) {
                is VmReadOutcome.Failed -> return BoundReadOutcome.Failed(read.reason)
                VmReadOutcome.Unavailable -> return BoundReadOutcome.Failed("dictionary header unavailable")
                is VmReadOutcome.Data ->
                    read.bytes.takeIf { it.size == DICT_HEADER_BYTES }
                        ?: return BoundReadOutcome.Failed("dictionary header truncated")
            }
        val hBuf = ByteBuffer.wrap(dictHeader).order(ByteOrder.LITTLE_ENDIAN)
        val entryCount = hBuf.getInt(DICT_ENTRY_COUNT_OFFSET).toLong() and UINT32_MASK
        val stringBytesUsed = hBuf.getInt(DICT_STRING_BYTES_USED_OFFSET).toLong() and UINT32_MASK
        val inBounds =
            entryCount <= MAX_DICT_ENTRIES &&
                stringBytesUsed <= MAX_DICT_STRING_BYTES &&
                (methodEntryId.toLong() and UINT32_MASK) < entryCount
        return if (inBounds) {
            BoundReadOutcome.Valid(stringBytesUsed)
        } else {
            BoundReadOutcome.Failed("dictionary entry out of bounds for id=$methodEntryId")
        }
    }

    context(arena: NativeArena)
    private fun decodeDictEntry(
        tid: Tid,
        dictAddr: Long,
        entryBytes: ByteArray,
        stringBytesUsed: Long,
    ): DictResolveOutcome {
        val eBuf = ByteBuffer.wrap(entryBytes).order(ByteOrder.LITTLE_ENDIAN)
        val owner =
            when (
                val res =
                    readUtf8Slice(
                        tid = tid,
                        dictAddr = dictAddr,
                        offset = eBuf.getInt(ENTRY_OWNER_OFF_OFFSET).toLong() and UINT32_MASK,
                        length = eBuf.getShort(ENTRY_OWNER_LEN_OFFSET).toInt() and UINT16_MASK,
                        stringBytesUsed = stringBytesUsed,
                    )
            ) {
                is StringReadOutcome.Failed -> return DictResolveOutcome.Failed(res.reason)
                is StringReadOutcome.Value -> res.text
            }
        val name =
            when (
                val res =
                    readUtf8Slice(
                        tid = tid,
                        dictAddr = dictAddr,
                        offset = eBuf.getInt(ENTRY_NAME_OFF_OFFSET).toLong() and UINT32_MASK,
                        length = eBuf.getShort(ENTRY_NAME_LEN_OFFSET).toInt() and UINT16_MASK,
                        stringBytesUsed = stringBytesUsed,
                    )
            ) {
                is StringReadOutcome.Failed -> return DictResolveOutcome.Failed(res.reason)
                is StringReadOutcome.Value -> res.text
            }
        val desc =
            when (
                val res =
                    readUtf8Slice(
                        tid = tid,
                        dictAddr = dictAddr,
                        offset = eBuf.getInt(ENTRY_DESC_OFF_OFFSET).toLong() and UINT32_MASK,
                        length = eBuf.getShort(ENTRY_DESC_LEN_OFFSET).toInt() and UINT16_MASK,
                        stringBytesUsed = stringBytesUsed,
                    )
            ) {
                is StringReadOutcome.Failed -> return DictResolveOutcome.Failed(res.reason)
                is StringReadOutcome.Value -> res.text
            }
        return if (isValidDictString(owner) && isValidDictString(name) && isValidDictString(desc)) {
            DictResolveOutcome.Found(DictEntry(owner, name, desc))
        } else {
            DictResolveOutcome.Failed("dictionary string empty or contains control characters")
        }
    }

    private sealed interface StringReadOutcome {
        data class Value(
            val text: String,
        ) : StringReadOutcome

        data class Failed(
            val reason: String,
        ) : StringReadOutcome
    }

    context(arena: NativeArena)
    private fun readUtf8Slice(
        tid: Tid,
        dictAddr: Long,
        offset: Long,
        length: Int,
        stringBytesUsed: Long,
    ): StringReadOutcome {
        val validRange = offset >= 0L && offset <= stringBytesUsed && offset + length <= stringBytesUsed
        return when {
            length == 0 -> StringReadOutcome.Value("")
            !validRange -> StringReadOutcome.Failed("dictionary string offset out of bounds")
            else ->
                when (val read = safeReadBytes(tid, dictAddr + DICT_STRINGS_OFFSET + offset, length)) {
                    is VmReadOutcome.Failed -> StringReadOutcome.Failed(read.reason)
                    VmReadOutcome.Unavailable -> StringReadOutcome.Failed("dictionary string unavailable")
                    is VmReadOutcome.Data -> {
                        val decoded =
                            read.bytes
                                .takeIf { it.size == length }
                                ?.let(::decodeStrictUtf8)
                        if (decoded != null) {
                            StringReadOutcome.Value(decoded)
                        } else {
                            StringReadOutcome.Failed("dictionary string invalid utf-8")
                        }
                    }
                }
        }
    }

    private fun isValidDictString(value: String): Boolean =
        value.isNotEmpty() && value.none { ch -> ch.code < ASCII_PRINTABLE_MIN || ch.code == ASCII_DEL }

    private fun decodeStrictUtf8(bytes: ByteArray): String? =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }

    private fun normalizeOwnerClassName(raw: String): String {
        val unwrapped =
            if (raw.startsWith('L') && raw.endsWith(';') && raw.length > 2) {
                raw.substring(1, raw.length - 1)
            } else {
                raw
            }
        return unwrapped.replace('/', '.')
    }

    private fun slotAddress(
        header: BootstrapHeader,
        index: Int,
    ): Long = header.slotsAddr + index.toLong() * header.slotStride.toLong()

    private fun parseBootstrap(bytes: ByteArray): BootstrapHeader? {
        if (bytes.size != BOOTSTRAP_BYTES) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val magic = buf.getInt(BS_MAGIC_OFFSET)
        val version = buf.getInt(BS_VERSION_OFFSET)
        val pid = buf.getInt(BS_PID_OFFSET)
        val maxSlots = buf.getInt(BS_MAX_SLOTS_OFFSET)
        val slotsAddr = buf.getLong(BS_SLOTS_ADDR_OFFSET)
        val dictAddr = buf.getLong(BS_DICT_ADDR_OFFSET)
        val slotStride = buf.getInt(BS_SLOT_STRIDE_OFFSET)
        val dictBytes = buf.getInt(BS_DICT_BYTES_OFFSET)
        val generation = buf.getLong(BS_GENERATION_OFFSET)

        val validMagic = magic == BOOTSTRAP_MAGIC
        val validVersion = version == BOOTSTRAP_VERSION
        val validPid = pid > 0
        val validSlots = maxSlots in 1..MAX_ALLOWED_SLOTS
        val validStride = slotStride == SLOT_BYTES
        val validDict = dictBytes == DICT_TOTAL_BYTES
        val validRegions =
            validSlots &&
                validStride &&
                validDict &&
                validateAddressRegions(slotsAddr, maxSlots, slotStride, dictAddr, dictBytes)
        return if (validMagic && validVersion && validPid && validRegions) {
            BootstrapHeader(pid, maxSlots, slotsAddr, dictAddr, slotStride, dictBytes, generation)
        } else {
            null
        }
    }

    private fun validateAddressRegions(
        slotsAddr: Long,
        maxSlots: Int,
        slotStride: Int,
        dictAddr: Long,
        dictBytes: Int,
    ): Boolean {
        if ((slotsAddr and SLOTS_ALIGN_MASK) != 0L || (dictAddr and DICT_ALIGN_MASK) != 0L) return false
        if (slotsAddr <= 0L || slotsAddr > MAX_CANONICAL_USER_ADDR) return false
        if (dictAddr <= 0L || dictAddr > MAX_CANONICAL_USER_ADDR) return false
        return try {
            val slotsSpan = Math.multiplyExact(maxSlots.toLong(), slotStride.toLong())
            val slotsEnd = Math.addExact(slotsAddr, slotsSpan)
            val dictEnd = Math.addExact(dictAddr, dictBytes.toLong())
            val inUserSpace = slotsEnd <= MAX_CANONICAL_USER_ADDR && dictEnd <= MAX_CANONICAL_USER_ADDR
            val nonOverlapping = slotsEnd <= dictAddr || dictEnd <= slotsAddr
            inUserSpace && nonOverlapping
        } catch (_: ArithmeticException) {
            false
        }
    }

    internal companion object {
        internal const val BOOTSTRAP_MAGIC: Int = 0x4D575353
        internal const val BOOTSTRAP_VERSION: Int = 2
        internal const val BOOTSTRAP_BYTES: Int = 64
        private const val MAX_ALLOWED_SLOTS: Int = 1024
        internal const val MAX_FRAMES: Int = 128
        internal const val MAX_DICT_ENTRIES: Int = 4096
        internal const val MAX_DICT_STRING_BYTES: Long = 1048576L
        private const val MAX_SEQLOCK_RETRIES: Int = 1
        private const val HEX_RADIX: Int = 16
        private const val OCTAL_RADIX: Int = 8

        private const val UINT16_MASK: Int = 0xFFFF
        private const val UINT32_MASK: Long = 0xFFFF_FFFFL
        private const val SLOTS_ALIGN_MASK: Long = 63L
        private const val DICT_ALIGN_MASK: Long = 7L
        internal const val MAX_CANONICAL_USER_ADDR: Long = 0x0000_FFFF_FFFF_FFFFL
        private const val GROUP_OTHER_PERM_MASK: Int = 0b000_111_111
        private const val PERM_BITS_MASK: Int = 0b111_111_111
        private const val ASCII_PRINTABLE_MIN: Int = 0x20
        private const val ASCII_DEL: Int = 0x7F
        private const val STAT_UID_OFFSET_AMD64: Long = 28L
        private const val STAT_UID_OFFSET_AARCH64: Long = 24L
        private const val PROC_STAT_STARTTIME_INDEX: Int = 19

        // mw_stack_slot_bootstrap_v1 offsets
        private const val BS_MAGIC_OFFSET: Int = 0
        private const val BS_VERSION_OFFSET: Int = 4
        private const val BS_PID_OFFSET: Int = 8
        private const val BS_MAX_SLOTS_OFFSET: Int = 12
        private const val BS_SLOTS_ADDR_OFFSET: Int = 16
        private const val BS_DICT_ADDR_OFFSET: Int = 24
        private const val BS_SLOT_STRIDE_OFFSET: Int = 32
        private const val BS_DICT_BYTES_OFFSET: Int = 36
        private const val BS_GENERATION_OFFSET: Int = 40

        // mw_stack_slot_v1 layout (ABI v2)
        internal const val SLOT_BYTES: Int = 1088
        internal const val SLOT_SEQ_OFFSET: Int = 0
        internal const val SLOT_TID_OFFSET: Int = 8
        internal const val SLOT_FLAGS_OFFSET: Int = 12
        internal const val SLOT_INVOCATION_ID_OFFSET: Int = 16
        internal const val SLOT_SYMBOL_GEN_OFFSET: Int = 24
        internal const val SLOT_PRIMARY_OPERAND_OFFSET: Int = 32
        internal const val SLOT_BINDING_KIND_OFFSET: Int = 40
        internal const val SLOT_DEPTH_OFFSET: Int = 44
        internal const val SLOT_FRAMES_OFFSET: Int = 48
        internal const val FRAME_BYTES: Int = 8

        // Slot flags
        internal const val MW_SLOT_FLAG_ACTIVE: Int = 1 shl 0
        internal const val MW_SLOT_FLAG_VIRTUAL_THREAD: Int = 1 shl 1
        internal const val MW_SLOT_FLAG_TRUNCATED: Int = 1 shl 2
        internal const val MW_SLOT_FLAG_CAPTURE_FAILED: Int = 1 shl 3
        internal const val MW_SLOT_FLAG_GENERATION_INVALID: Int = 1 shl 4
        internal const val MW_SLOT_FLAG_DICT_OVERFLOW: Int = 1 shl 5

        // mw_stack_dict_v1 layout (ABI v2)
        internal const val DICT_HEADER_BYTES: Int = 24
        internal const val DICT_ENTRY_COUNT_OFFSET: Int = 0
        internal const val DICT_STRING_BYTES_USED_OFFSET: Int = 4
        internal const val DICT_SLOT_OVERFLOW_OFFSET: Int = 8
        internal const val DICT_ENTRY_OVERFLOW_OFFSET: Int = 12
        internal const val DICT_STRING_OVERFLOW_OFFSET: Int = 16
        internal const val DICT_TRUNCATED_FRAME_OFFSET: Int = 20
        internal const val DICT_ENTRIES_OFFSET: Long = 24L
        internal const val DICT_ENTRY_BYTES: Int = 24
        internal const val DICT_STRINGS_OFFSET: Long = 98328L
        internal const val DICT_TOTAL_BYTES: Int = 1146904

        // mw_stack_dict_entry_v1 offsets
        private const val ENTRY_OWNER_OFF_OFFSET: Int = 0
        private const val ENTRY_OWNER_LEN_OFFSET: Int = 4
        private const val ENTRY_NAME_OFF_OFFSET: Int = 8
        private const val ENTRY_NAME_LEN_OFFSET: Int = 12
        private const val ENTRY_DESC_LEN_OFFSET: Int = 14
        private const val ENTRY_DESC_OFF_OFFSET: Int = 16

        private fun statUidOffsetFor(arch: Arch): Long =
            when (arch) {
                Arch.AMD64 -> STAT_UID_OFFSET_AMD64
                Arch.AARCH64 -> STAT_UID_OFFSET_AARCH64
            }

        /** Reads field 22 (`starttime` in clock ticks since boot) from `/proc/<pid>/stat`. */
        internal fun readProcStarttimeTicks(pid: Int): Long? {
            if (pid <= 0) return null
            return try {
                val raw = Files.readString(Path.of("/proc/$pid/stat"))
                val closeParen = raw.lastIndexOf(')')
                if (closeParen < 0 || closeParen + 2 >= raw.length) return null
                val fields = raw.substring(closeParen + 2).trim().split(' ')
                fields.getOrNull(PROC_STAT_STARTTIME_INDEX)?.toLongOrNull()
            } catch (_: IOException) {
                null
            }
        }

        private fun procTaskExists(
            targetPid: Int,
            tid: Int,
        ): Boolean =
            targetPid > 0 &&
                tid > 0 &&
                Files.exists(Path.of("/proc/$targetPid/task/$tid"), LinkOption.NOFOLLOW_LINKS)
    }
}
