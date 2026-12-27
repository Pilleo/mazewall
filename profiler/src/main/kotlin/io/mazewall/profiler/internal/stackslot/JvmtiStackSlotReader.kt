package io.mazewall.profiler.internal.stackslot

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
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
import java.nio.file.StandardOpenOption

/**
 * Unprivileged, read-only reader for the Architecture B JVMTI seqlock TLS slot table
 * defined in `profiler-jvmti-ebpf/native/include/stack_slot_abi.h`.
 *
 * Security invariants:
 * - Bounded `process_vm_readv` reads only; never follows arbitrary untrusted pointers.
 * - Single seqlock retry; torn/odd/corrupt reads fail closed to [StackSlotReadResult.TornOrUnavailable].
 * - Virtual threads (`MW_SLOT_FLAG_VIRTUAL_THREAD`) return [StackSlotReadResult.VirtualThreadUnsupported]
 *   with zero carrier stack frames (`ADR-003`).
 * - Inactive slots return [StackSlotReadResult.Unknown] so unhooked JNI/FFM syscalls are never misattributed.
 */
internal class JvmtiStackSlotReader(
    private val bootstrapPath: Path,
    private val memoryReader: ProfilerMemoryReader,
) {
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

    private var bootstrap: BootstrapHeader? = null
    private val slotIndexByTid = HashMap<Int, Int>()
    private val dictCache = HashMap<Int, DictEntry>()

    context(arena: NativeArena)
    fun read(tid: Tid): StackSlotReadResult {
        val header = bootstrap ?: loadBootstrap() ?: return StackSlotReadResult.TornOrUnavailable("bootstrap unavailable")
        val slotBytes = findSlotForTid(tid, header) ?: return StackSlotReadResult.Unknown
        return readAndDecodeSlot(tid, header, slotBytes)
    }

    private fun loadBootstrap(): BootstrapHeader? {
        val isRegular =
            Files.exists(bootstrapPath, LinkOption.NOFOLLOW_LINKS) &&
                Files.isRegularFile(bootstrapPath, LinkOption.NOFOLLOW_LINKS)
        val parsed = if (isRegular) readExactBootstrapBytes()?.let(::parseBootstrap) else null
        if (parsed != null) {
            bootstrap = parsed
        }
        return parsed
    }

    private fun readExactBootstrapBytes(): ByteArray? =
        try {
            Files.newInputStream(bootstrapPath, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { input ->
                val buf = ByteArray(BOOTSTRAP_BYTES)
                var offset = 0
                while (offset < BOOTSTRAP_BYTES) {
                    val read = input.read(buf, offset, BOOTSTRAP_BYTES - offset)
                    if (read < 0) return null
                    offset += read
                }
                if (input.read() >= 0) null else buf
            }
        } catch (_: IOException) {
            null
        }

    context(arena: NativeArena)
    private fun findSlotForTid(
        tid: Tid,
        header: BootstrapHeader,
    ): ByteArray? {
        val cachedIndex = slotIndexByTid[tid.value]
        if (cachedIndex != null) {
            val slotAddr = slotAddress(header, cachedIndex)
            val bytes = memoryReader.readBytes(tid, slotAddr, SLOT_BYTES)
            if (bytes != null && bytes.size == SLOT_BYTES) {
                val slotTid = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(SLOT_TID_OFFSET)
                if (slotTid == tid.value) return bytes
            }
            slotIndexByTid.remove(tid.value)
        }
        for (index in 0 until header.maxSlots) {
            val slotAddr = slotAddress(header, index)
            val tidBytes = memoryReader.readBytes(tid, slotAddr + SLOT_TID_OFFSET, Int.SIZE_BYTES) ?: continue
            if (tidBytes.size != Int.SIZE_BYTES) continue
            val slotTid = ByteBuffer.wrap(tidBytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0)
            if (slotTid == tid.value) {
                slotIndexByTid[tid.value] = index
                return memoryReader.readBytes(tid, slotAddr, SLOT_BYTES)
            }
        }
        return null
    }

    context(arena: NativeArena)
    private fun readAndDecodeSlot(
        tid: Tid,
        header: BootstrapHeader,
        initialBytes: ByteArray,
    ): StackSlotReadResult {
        val slotIndex = slotIndexByTid[tid.value] ?: return StackSlotReadResult.Unknown
        val slotAddr = slotAddress(header, slotIndex)
        var attemptBytes: ByteArray? = initialBytes
        var outcome: StackSlotReadResult? = null
        repeat(MAX_SEQLOCK_RETRIES + 1) {
            if (outcome != null) return@repeat
            val bytes = attemptBytes ?: memoryReader.readBytes(tid, slotAddr, SLOT_BYTES)
            outcome = attemptReadSlot(tid, header, slotAddr, bytes)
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
            else -> confirmSeqlockAndDecode(tid, header, slotAddr, seq1, buf)
        }
    }

    context(arena: NativeArena)
    private fun confirmSeqlockAndDecode(
        tid: Tid,
        header: BootstrapHeader,
        slotAddr: Long,
        seq1: Long,
        buf: ByteBuffer,
    ): StackSlotReadResult? {
        val seq2Bytes = memoryReader.readBytes(tid, slotAddr + SLOT_SEQ_OFFSET, Long.SIZE_BYTES)
        if (seq2Bytes == null || seq2Bytes.size != Long.SIZE_BYTES) {
            return StackSlotReadResult.TornOrUnavailable("seqlock confirm read failed")
        }
        val seq2 = ByteBuffer.wrap(seq2Bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
        return if (seq1 != seq2) null else decodeStableSlot(tid, header, buf)
    }

    context(arena: NativeArena)
    private fun decodeStableSlot(
        tid: Tid,
        header: BootstrapHeader,
        buf: ByteBuffer,
    ): StackSlotReadResult {
        val flags = buf.getInt(SLOT_FLAGS_OFFSET)
        val depth = buf.getInt(SLOT_DEPTH_OFFSET)
        return when {
            (flags and MW_SLOT_FLAG_ACTIVE) == 0 -> StackSlotReadResult.Unknown
            (flags and MW_SLOT_FLAG_VIRTUAL_THREAD) != 0 -> StackSlotReadResult.VirtualThreadUnsupported
            (flags and (MW_SLOT_FLAG_CAPTURE_FAILED or MW_SLOT_FLAG_GENERATION_INVALID)) != 0 ->
                StackSlotReadResult.TornOrUnavailable("slot flags=0x${flags.toUInt().toString(HEX_RADIX)}")
            depth < 0 || depth > MAX_FRAMES -> StackSlotReadResult.TornOrUnavailable("invalid depth=$depth")
            else -> decodeFrames(tid, header, buf, depth, buf.getLong(SLOT_INVOCATION_ID_OFFSET))
        }
    }

    context(arena: NativeArena)
    private fun decodeFrames(
        tid: Tid,
        header: BootstrapHeader,
        buf: ByteBuffer,
        depth: Int,
        invocationId: Long,
    ): StackSlotReadResult {
        val frames = ArrayList<StackSlotFrame>(depth)
        for (i in 0 until depth) {
            val frameOffset = SLOT_FRAMES_OFFSET + i * FRAME_BYTES
            val methodEntryId = buf.getInt(frameOffset)
            val bci = buf.getInt(frameOffset + Int.SIZE_BYTES)
            val dictEntry =
                resolveDictEntry(tid, header, methodEntryId)
                    ?: return StackSlotReadResult.TornOrUnavailable("dictionary entry unavailable for id=$methodEntryId")
            frames.add(
                StackSlotFrame(
                    owner = normalizeOwnerClassName(dictEntry.owner),
                    name = dictEntry.name,
                    descriptor = dictEntry.descriptor,
                    bci = bci,
                ),
            )
        }
        return StackSlotReadResult.Captured(frames = frames, invocationId = invocationId)
    }

    context(arena: NativeArena)
    private fun resolveDictEntry(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): DictEntry? {
        if (methodEntryId < 0 || methodEntryId >= MAX_DICT_ENTRIES) return null
        return dictCache[methodEntryId] ?: loadDictEntry(tid, header, methodEntryId)
    }

    context(arena: NativeArena)
    private fun loadDictEntry(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): DictEntry? {
        val stringBytesUsed = readValidDictStringBound(tid, header, methodEntryId) ?: return null
        val entryAddr = header.dictAddr + DICT_ENTRIES_OFFSET + methodEntryId.toLong() * DICT_ENTRY_BYTES
        val entryBytes = memoryReader.readBytes(tid, entryAddr, DICT_ENTRY_BYTES)?.takeIf { it.size == DICT_ENTRY_BYTES } ?: return null
        return decodeDictEntry(tid, header.dictAddr, entryBytes, stringBytesUsed)?.also {
            dictCache[methodEntryId] = it
        }
    }

    context(arena: NativeArena)
    private fun readValidDictStringBound(
        tid: Tid,
        header: BootstrapHeader,
        methodEntryId: Int,
    ): Long? {
        val dictHeader = memoryReader.readBytes(tid, header.dictAddr, DICT_HEADER_BYTES)?.takeIf { it.size == DICT_HEADER_BYTES } ?: return null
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
    ): DictEntry? {
        val eBuf = ByteBuffer.wrap(entryBytes).order(ByteOrder.LITTLE_ENDIAN)
        val owner =
            readUtf8Slice(
                tid = tid,
                dictAddr = dictAddr,
                offset = eBuf.getInt(ENTRY_OWNER_OFF_OFFSET).toLong() and UINT32_MASK,
                length = eBuf.getShort(ENTRY_OWNER_LEN_OFFSET).toInt() and UINT16_MASK,
                stringBytesUsed = stringBytesUsed,
            )
        val name =
            owner?.let {
                readUtf8Slice(
                    tid = tid,
                    dictAddr = dictAddr,
                    offset = eBuf.getInt(ENTRY_NAME_OFF_OFFSET).toLong() and UINT32_MASK,
                    length = eBuf.getShort(ENTRY_NAME_LEN_OFFSET).toInt() and UINT16_MASK,
                    stringBytesUsed = stringBytesUsed,
                )
            }
        val desc =
            name?.let {
                readUtf8Slice(
                    tid = tid,
                    dictAddr = dictAddr,
                    offset = eBuf.getInt(ENTRY_DESC_OFF_OFFSET).toLong() and UINT32_MASK,
                    length = eBuf.getShort(ENTRY_DESC_LEN_OFFSET).toInt() and UINT16_MASK,
                    stringBytesUsed = stringBytesUsed,
                )
            }
        return if (owner != null && name != null && desc != null) DictEntry(owner, name, desc) else null
    }

    context(arena: NativeArena)
    private fun readUtf8Slice(
        tid: Tid,
        dictAddr: Long,
        offset: Long,
        length: Int,
        stringBytesUsed: Long,
    ): String? {
        val validRange = offset >= 0L && offset <= stringBytesUsed && offset + length <= stringBytesUsed
        return when {
            length == 0 -> ""
            !validRange -> null
            else ->
                memoryReader
                    .readBytes(tid, dictAddr + DICT_STRINGS_OFFSET + offset, length)
                    ?.takeIf { it.size == length }
                    ?.let(::decodeStrictUtf8)
        }
    }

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
        val validSlots = maxSlots in 1..MAX_ALLOWED_SLOTS
        val validStride = slotStride == SLOT_BYTES
        val validDict = dictBytes == DICT_TOTAL_BYTES
        val validAddrs = slotsAddr != 0L && dictAddr != 0L
        return if (validMagic && validVersion && validSlots && validStride && validDict && validAddrs) {
            BootstrapHeader(pid, maxSlots, slotsAddr, dictAddr, slotStride, dictBytes, generation)
        } else {
            null
        }
    }

    internal companion object {
        internal const val BOOTSTRAP_MAGIC: Int = 0x4D575353
        internal const val BOOTSTRAP_VERSION: Int = 1
        internal const val BOOTSTRAP_BYTES: Int = 64
        private const val MAX_ALLOWED_SLOTS: Int = 1024
        internal const val MAX_FRAMES: Int = 64
        internal const val MAX_DICT_ENTRIES: Int = 4096
        internal const val MAX_DICT_STRING_BYTES: Long = 1048576L
        private const val MAX_SEQLOCK_RETRIES: Int = 1
        private const val HEX_RADIX: Int = 16

        private const val UINT16_MASK: Int = 0xFFFF
        private const val UINT32_MASK: Long = 0xFFFF_FFFFL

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

        // mw_stack_slot_v1 layout
        internal const val SLOT_BYTES: Int = 576
        internal const val SLOT_SEQ_OFFSET: Int = 0
        internal const val SLOT_TID_OFFSET: Int = 8
        internal const val SLOT_FLAGS_OFFSET: Int = 12
        internal const val SLOT_INVOCATION_ID_OFFSET: Int = 16
        internal const val SLOT_SYMBOL_GEN_OFFSET: Int = 24
        internal const val SLOT_BINDING_KIND_OFFSET: Int = 32
        internal const val SLOT_DEPTH_OFFSET: Int = 36
        internal const val SLOT_FRAMES_OFFSET: Int = 40
        internal const val FRAME_BYTES: Int = 8

        // Slot flags
        internal const val MW_SLOT_FLAG_ACTIVE: Int = 1 shl 0
        internal const val MW_SLOT_FLAG_VIRTUAL_THREAD: Int = 1 shl 1
        internal const val MW_SLOT_FLAG_TRUNCATED: Int = 1 shl 2
        internal const val MW_SLOT_FLAG_CAPTURE_FAILED: Int = 1 shl 3
        internal const val MW_SLOT_FLAG_GENERATION_INVALID: Int = 1 shl 4

        // mw_stack_dict_v1 layout
        internal const val DICT_HEADER_BYTES: Int = 8
        internal const val DICT_ENTRY_COUNT_OFFSET: Int = 0
        internal const val DICT_STRING_BYTES_USED_OFFSET: Int = 4
        internal const val DICT_ENTRIES_OFFSET: Long = 8L
        internal const val DICT_ENTRY_BYTES: Int = 24
        internal const val DICT_STRINGS_OFFSET: Long = 98312L
        internal const val DICT_TOTAL_BYTES: Int = 1146888

        // mw_stack_dict_entry_v1 offsets
        private const val ENTRY_OWNER_OFF_OFFSET: Int = 0
        private const val ENTRY_OWNER_LEN_OFFSET: Int = 4
        private const val ENTRY_NAME_OFF_OFFSET: Int = 8
        private const val ENTRY_NAME_LEN_OFFSET: Int = 12
        private const val ENTRY_DESC_LEN_OFFSET: Int = 14
        private const val ENTRY_DESC_OFF_OFFSET: Int = 16
    }
}
