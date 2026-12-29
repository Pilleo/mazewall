package io.mazewall.profiler.internal.stackslot

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.internal.engine.ProfilerMemoryReader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger

/** Unprivileged, read-only reader for the Architecture B JVMTI seqlock TLS slot table (ABI v2). */
internal class JvmtiStackSlotReader internal constructor(
    private val bootstrapPath: Path,
    private val memoryReader: ProfilerMemoryReader,
    private val nativeEngine: NativeEngine? = null,
    private val arch: Arch = Arch.current(),
    private val bootstrapBytesProvider: (() -> BootstrapReadOutcome)? = null,
    private val starttimeProvider: (Int) -> Long? = StackSlotBootstrapCodec::readProcStarttimeTicks,
    private val taskExistsProvider: (Int, Int) -> Boolean = StackSlotBootstrapCodec::procTaskExists,
) {
    internal sealed interface BootstrapReadOutcome {
        data class Bytes(
            val data: ByteArray,
        ) : BootstrapReadOutcome

        data object Pending : BootstrapReadOutcome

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

    private sealed interface BootstrapLoadOutcome {
        data class Loaded(
            val header: BootstrapHeader,
        ) : BootstrapLoadOutcome

        data object Pending : BootstrapLoadOutcome

        data class Rejected(
            val reason: String,
        ) : BootstrapLoadOutcome
    }

    private sealed interface StringReadOutcome {
        data class Value(
            val text: String,
        ) : StringReadOutcome

        data class Failed(
            val reason: String,
        ) : StringReadOutcome
    }

    @Volatile
    private var boundTargetPid: Int? = null

    @Volatile
    private var boundStarttimeTicks: Long? = null

    @Volatile
    private var bootstrap: BootstrapHeader? = null
    private val pendingBootstrapReads = AtomicInteger(0)
    private val slotIndexByTid = HashMap<Int, Int>()
    private val dictCache = HashMap<Int, DictEntry>()

    constructor(
        bootstrapPath: Path,
        memoryReader: ProfilerMemoryReader,
        nativeEngine: NativeEngine,
    ) : this(bootstrapPath, memoryReader, nativeEngine, Arch.current())

    fun wasBootstrapLoaded(): Boolean = bootstrap != null

    fun bootstrapPendingCount(): Int = pendingBootstrapReads.get()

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
        val precheckFailure =
            when {
                targetPid != null && !taskExistsProvider(targetPid, tid.value) -> StackSlotReadResult.Unknown
                else -> verifyBoundStarttimeReason()?.let(StackSlotReadResult::TornOrUnavailable)
            }
        return precheckFailure ?: readWithHeader(tid)
    }

    context(arena: NativeArena)
    private fun readWithHeader(tid: Tid): StackSlotReadResult {
        val header =
            bootstrap
                ?: when (val loaded = loadBootstrap()) {
                    is BootstrapLoadOutcome.Loaded -> loaded.header
                    BootstrapLoadOutcome.Pending -> return StackSlotReadResult.Unknown
                    is BootstrapLoadOutcome.Rejected -> return StackSlotReadResult.TornOrUnavailable(loaded.reason)
                }
        return when (val lookup = findSlotForTid(tid, header)) {
            SlotLookupOutcome.NotFound -> StackSlotReadResult.Unknown
            is SlotLookupOutcome.Failed -> StackSlotReadResult.TornOrUnavailable(lookup.reason)
            is SlotLookupOutcome.Found -> readAndDecodeSlot(tid, header, lookup.index, lookup.bytes)
        }
    }

    context(arena: NativeArena)
    fun readSaturationStats(tid: Tid): StackSlotSaturationStats? {
        val header = bootstrap ?: return null
        val dictHeader =
            when (val read = safeReadBytes(tid, header.dictAddr, DICT_HEADER_BYTES)) {
                is VmReadOutcome.Data -> read.bytes.takeIf { it.size == DICT_HEADER_BYTES }
                VmReadOutcome.Unavailable, is VmReadOutcome.Failed -> null
            } ?: return null
        val buf = ByteBuffer.wrap(dictHeader).order(ByteOrder.LITTLE_ENDIAN)
        return StackSlotSaturationStats(
            slotOverflows = buf.getInt(DICT_SLOT_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictEntryOverflows = buf.getInt(DICT_ENTRY_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictStringOverflows = buf.getInt(DICT_STRING_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            truncatedFrames = buf.getInt(DICT_TRUNCATED_FRAME_OFFSET).toLong() and UINT32_MASK,
        )
    }

    private fun verifyBoundStarttimeReason(): String? {
        val targetPid = boundTargetPid ?: return null
        val expected = boundStarttimeTicks ?: return "target_pid_incarnation_unavailable"
        return if (starttimeProvider(targetPid) == expected) null else "target_pid_incarnation_mismatch"
    }

    private fun loadBootstrap(): BootstrapLoadOutcome {
        val engine = nativeEngine
        val readOutcome =
            bootstrapBytesProvider?.invoke()
                ?: if (engine != null) {
                    StackSlotBootstrapCodec.readBootstrapViaNativeEngine(engine, arch, bootstrapPath)
                } else {
                    BootstrapReadOutcome.Rejected("bootstrap_engine_unavailable")
                }
        return when (readOutcome) {
            BootstrapReadOutcome.Pending -> {
                pendingBootstrapReads.incrementAndGet()
                BootstrapLoadOutcome.Pending
            }
            is BootstrapReadOutcome.Rejected -> BootstrapLoadOutcome.Rejected(readOutcome.reason)
            is BootstrapReadOutcome.Bytes -> validateAndStoreBootstrap(readOutcome.data)
        }
    }

    private fun validateAndStoreBootstrap(bytes: ByteArray): BootstrapLoadOutcome {
        val parsed = StackSlotBootstrapCodec.parseBootstrap(bytes) ?: return BootstrapLoadOutcome.Rejected("bootstrap_invalid_header")
        val targetPid = boundTargetPid
        val error =
            when {
                targetPid != null && parsed.pid != targetPid -> "bootstrap_pid_mismatch:expected=$targetPid,actual=${parsed.pid}"
                else -> verifyBoundStarttimeReason()
            }
        return if (error != null) {
            BootstrapLoadOutcome.Rejected(error)
        } else {
            bootstrap = parsed
            BootstrapLoadOutcome.Loaded(parsed)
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
    ): SlotLookupOutcome =
        when (val cached = probeCachedSlot(tid, header)) {
            is SlotLookupOutcome.Found, is SlotLookupOutcome.Failed -> cached
            SlotLookupOutcome.NotFound -> scanSlotsForTid(tid, header)
        }

    context(arena: NativeArena)
    private fun probeCachedSlot(
        tid: Tid,
        header: BootstrapHeader,
    ): SlotLookupOutcome {
        val cachedIndex = slotIndexByTid[tid.value] ?: return SlotLookupOutcome.NotFound
        val matched =
            when (val read = safeReadBytes(tid, slotAddress(header, cachedIndex), SLOT_BYTES)) {
                is VmReadOutcome.Failed -> return SlotLookupOutcome.Failed(read.reason)
                is VmReadOutcome.Data ->
                    read.bytes.takeIf { it.size == SLOT_BYTES && StackSlotBootstrapCodec.readIntLe(it, SLOT_TID_OFFSET) == tid.value }
                VmReadOutcome.Unavailable -> null
            }
        if (matched == null) slotIndexByTid.remove(tid.value)
        return if (matched != null) SlotLookupOutcome.Found(cachedIndex, matched) else SlotLookupOutcome.NotFound
    }

    context(arena: NativeArena)
    private fun scanSlotsForTid(
        tid: Tid,
        header: BootstrapHeader,
    ): SlotLookupOutcome {
        for (index in 0 until header.maxSlots) {
            val slotAddr = slotAddress(header, index)
            val slotTid =
                when (val tidRead = safeReadBytes(tid, slotAddr + SLOT_TID_OFFSET, Int.SIZE_BYTES)) {
                    is VmReadOutcome.Failed -> return SlotLookupOutcome.Failed(tidRead.reason)
                    VmReadOutcome.Unavailable -> continue
                    is VmReadOutcome.Data ->
                        tidRead.bytes.takeIf { it.size == Int.SIZE_BYTES }?.let { StackSlotBootstrapCodec.readIntLe(it, 0) } ?: continue
                }
            if (slotTid == tid.value) return readFullSlotAt(tid, index, slotAddr)
        }
        return SlotLookupOutcome.NotFound
    }

    context(arena: NativeArena)
    private fun readFullSlotAt(
        tid: Tid,
        index: Int,
        slotAddr: Long,
    ): SlotLookupOutcome =
        when (val fullRead = safeReadBytes(tid, slotAddr, SLOT_BYTES)) {
            is VmReadOutcome.Failed -> SlotLookupOutcome.Failed(fullRead.reason)
            VmReadOutcome.Unavailable -> SlotLookupOutcome.Failed("slot read failed")
            is VmReadOutcome.Data ->
                if (fullRead.bytes.size == SLOT_BYTES) SlotLookupOutcome.Found(index, fullRead.bytes) else SlotLookupOutcome.Failed("slot read truncated")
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
            if (outcome == null) attemptBytes = null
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
        if (bytes == null || bytes.size != SLOT_BYTES) return StackSlotReadResult.TornOrUnavailable("slot read failed")
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val seq1 = buf.getLong(SLOT_SEQ_OFFSET)
        return when {
            buf.getInt(SLOT_TID_OFFSET) != tid.value -> {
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
        val read = safeReadBytes(tid, slotAddr + SLOT_SEQ_OFFSET, Long.SIZE_BYTES)
        val seq2Bytes = if (read is VmReadOutcome.Data) read.bytes.takeIf { it.size == Long.SIZE_BYTES } else null
        if (seq2Bytes == null) {
            val reason = if (read is VmReadOutcome.Failed) read.reason else "seqlock confirm read failed"
            return StackSlotReadResult.TornOrUnavailable(reason)
        }
        val seq2 = ByteBuffer.wrap(seq2Bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
        val decoded = if (seq1 != seq2) null else decodeStableSlot(tid, header, buf)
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
            MW_SLOT_FLAG_CAPTURE_FAILED or MW_SLOT_FLAG_GENERATION_INVALID or MW_SLOT_FLAG_TRUNCATED or MW_SLOT_FLAG_DICT_OVERFLOW
        return when {
            (flags and MW_SLOT_FLAG_ACTIVE) == 0 -> StackSlotReadResult.Unknown
            (flags and MW_SLOT_FLAG_VIRTUAL_THREAD) != 0 -> StackSlotReadResult.VirtualThreadUnsupported
            (flags and rejectFlags) != 0 -> StackSlotReadResult.TornOrUnavailable("slot flags=0x${flags.toUInt().toString(HEX_RADIX)}")
            depth < 0 || depth > MAX_FRAMES -> StackSlotReadResult.TornOrUnavailable("invalid depth=$depth")
            else -> decodeFrames(tid, header, buf, depth, buf.getLong(SLOT_INVOCATION_ID_OFFSET), bindingKind, primaryOperand)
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
            if (!dictCache.containsKey(methodEntryId)) pendingDictEntries.add(methodEntryId to dictEntry)
            frames.add(StackSlotFrame(StackSlotBootstrapCodec.normalizeOwnerClassName(dictEntry.owner), dictEntry.name, dictEntry.descriptor, bci))
        }
        for ((id, entry) in pendingDictEntries) dictCache[id] = entry
        return StackSlotReadResult.Captured(frames, invocationId, bindingKind, primaryOperand)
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
        return dictCache[methodEntryId]?.let { DictResolveOutcome.Found(it) } ?: loadDictEntry(tid, header, methodEntryId)
    }

    context(arena: NativeArena)
    private fun loadDictEntry(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): DictResolveOutcome {
        val stringBytesUsed =
            readValidDictStringBound(tid, header, methodEntryId)
                ?: return DictResolveOutcome.Failed("dictionary entry out of bounds for id=$methodEntryId")
        val entryAddr = header.dictAddr + DICT_ENTRIES_OFFSET + methodEntryId.toLong() * DICT_ENTRY_BYTES
        return when (val read = safeReadBytes(tid, entryAddr, DICT_ENTRY_BYTES)) {
            is VmReadOutcome.Failed -> DictResolveOutcome.Failed(read.reason)
            VmReadOutcome.Unavailable -> DictResolveOutcome.Failed("dictionary entry unavailable for id=$methodEntryId")
            is VmReadOutcome.Data ->
                if (read.bytes.size == DICT_ENTRY_BYTES) {
                    decodeDictEntry(tid, header.dictAddr, read.bytes, stringBytesUsed)
                } else {
                    DictResolveOutcome.Failed("dictionary entry truncated for id=$methodEntryId")
                }
        }
    }

    context(arena: NativeArena)
    private fun readValidDictStringBound(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): Long? {
        val dictHeader =
            when (val read = safeReadBytes(tid, header.dictAddr, DICT_HEADER_BYTES)) {
                is VmReadOutcome.Data -> read.bytes.takeIf { it.size == DICT_HEADER_BYTES }
                VmReadOutcome.Unavailable, is VmReadOutcome.Failed -> null
            } ?: return null
        val hBuf = ByteBuffer.wrap(dictHeader).order(ByteOrder.LITTLE_ENDIAN)
        val entryCount = hBuf.getInt(DICT_ENTRY_COUNT_OFFSET).toLong() and UINT32_MASK
        val stringBytesUsed = hBuf.getInt(DICT_STRING_BYTES_USED_OFFSET).toLong() and UINT32_MASK
        val inBounds =
            entryCount <= MAX_DICT_ENTRIES &&
                stringBytesUsed <= MAX_DICT_STRING_BYTES &&
                (methodEntryId.toLong() and UINT32_MASK) < entryCount
        return if (inBounds) stringBytesUsed else null
    }

    context(arena: NativeArena)
    private fun decodeDictEntry(
        tid: Tid,
        dictAddr: Long,
        entryBytes: ByteArray,
        stringBytesUsed: Long,
    ): DictResolveOutcome {
        val eBuf = ByteBuffer.wrap(entryBytes).order(ByteOrder.LITTLE_ENDIAN)
        val specs =
            listOf(
                ENTRY_OWNER_OFF_OFFSET to ENTRY_OWNER_LEN_OFFSET,
                ENTRY_NAME_OFF_OFFSET to ENTRY_NAME_LEN_OFFSET,
                ENTRY_DESC_OFF_OFFSET to ENTRY_DESC_LEN_OFFSET,
            )
        val decoded = ArrayList<String>(specs.size)
        for ((offPos, lenPos) in specs) {
            val res =
                readUtf8Slice(
                    tid,
                    dictAddr,
                    eBuf.getInt(offPos).toLong() and UINT32_MASK,
                    eBuf.getShort(lenPos).toInt() and UINT16_MASK,
                    stringBytesUsed,
                )
            when (res) {
                is StringReadOutcome.Failed -> return DictResolveOutcome.Failed(res.reason)
                is StringReadOutcome.Value -> decoded.add(res.text)
            }
        }
        return if (decoded.all(StackSlotBootstrapCodec::isValidDictString)) {
            DictResolveOutcome.Found(DictEntry(decoded[0], decoded[1], decoded[2]))
        } else {
            DictResolveOutcome.Failed("dictionary string empty or contains control characters")
        }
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
                    is VmReadOutcome.Data ->
                        read.bytes
                            .takeIf { it.size == length }
                            ?.let(StackSlotBootstrapCodec::decodeStrictUtf8)
                            ?.let { StringReadOutcome.Value(it) }
                            ?: StringReadOutcome.Failed("dictionary string invalid utf-8")
                }
        }
    }

    private fun slotAddress(
        header: BootstrapHeader,
        index: Int,
    ): Long = header.slotsAddr + index.toLong() * header.slotStride.toLong()

    internal companion object {
        internal const val BOOTSTRAP_MAGIC: Int = 0x4D575353
        internal const val BOOTSTRAP_VERSION: Int = 2
        internal const val BOOTSTRAP_BYTES: Int = 64
        internal const val MAX_FRAMES: Int = 128
        internal const val MAX_DICT_ENTRIES: Int = 4096
        internal const val MAX_DICT_STRING_BYTES: Long = 1048576L
        private const val MAX_SEQLOCK_RETRIES: Int = 1
        private const val HEX_RADIX: Int = 16
        private const val UINT16_MASK: Int = 0xFFFF
        private const val UINT32_MASK: Long = 0xFFFF_FFFFL
        internal const val MAX_CANONICAL_USER_ADDR: Long = 0x0000_FFFF_FFFF_FFFFL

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

        internal const val MW_SLOT_FLAG_ACTIVE: Int = 1 shl 0
        internal const val MW_SLOT_FLAG_VIRTUAL_THREAD: Int = 1 shl 1
        internal const val MW_SLOT_FLAG_TRUNCATED: Int = 1 shl 2
        internal const val MW_SLOT_FLAG_CAPTURE_FAILED: Int = 1 shl 3
        internal const val MW_SLOT_FLAG_GENERATION_INVALID: Int = 1 shl 4
        internal const val MW_SLOT_FLAG_DICT_OVERFLOW: Int = 1 shl 5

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

        private const val ENTRY_OWNER_OFF_OFFSET: Int = 0
        private const val ENTRY_OWNER_LEN_OFFSET: Int = 4
        private const val ENTRY_NAME_OFF_OFFSET: Int = 8
        private const val ENTRY_NAME_LEN_OFFSET: Int = 12
        private const val ENTRY_DESC_LEN_OFFSET: Int = 14
        private const val ENTRY_DESC_OFF_OFFSET: Int = 16

        internal fun readProcStarttimeTicks(pid: Int): Long? = StackSlotBootstrapCodec.readProcStarttimeTicks(pid)
    }
}
