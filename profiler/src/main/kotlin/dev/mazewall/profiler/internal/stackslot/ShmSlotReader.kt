package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.memoryLoadLoadFence
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.readLongAcquire
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.lifecycle.Tid
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap

/**
 * ABI v4 read-only shared-memory reader for `JvmtiStackSlotReader`.
 *
 * Uses a sound seqlock copy (`readLongAcquire` -> `ManagedSegment.copy` -> `memoryLoadLoadFence` ->
 * `readLongAcquire`) with bounded retries (`<= 2`) and per-entry bounded dictionary reads
 * (`24 B` entry + `<= 4096 B` string slices). Never bulk-copies the 16 MiB string pool.
 */
internal class ShmSlotReader(
    private val mapping: NativeMapping,
    private val slotIndexByTid: ConcurrentHashMap<Int, Int>,
) {
    @Volatile
    var validated: Boolean = false
        private set

    private val dictEntryCache = ConcurrentHashMap<Int, DictEntry>()

    fun readFinalSaturationStats(): StackSlotSaturationStats? =
        try {
            val seg = mapping.asReadOnlySegment()
            if (seg.readIntAcquire(ShmRegionLayout.HDR_READY_OFF) != 1) null else readSaturationStats(seg)
        } catch (_: IllegalStateException) {
            null
        }

    fun read(
        tid: Tid,
        expectedPid: Int?,
        onPending: () -> Unit,
    ): StackSlotReadResult =
        try {
            val seg = mapping.asReadOnlySegment()
            when {
                !validated && seg.readIntAcquire(ShmRegionLayout.HDR_READY_OFF) == 0 -> {
                    onPending()
                    StackSlotReadResult.Unknown
                }
                !validated -> {
                    val err = ShmRegionLayout.validateHeader(seg, expectedPid)
                    if (err != null) {
                        StackSlotReadResult.TornOrUnavailable(err)
                    } else {
                        validated = true
                        readValidated(seg, tid)
                    }
                }
                else -> readValidated(seg, tid)
            }
        } catch (ex: IllegalStateException) {
            StackSlotReadResult.TornOrUnavailable("shm_closed:${ex.message ?: "IllegalStateException"}")
        }

    private fun readValidated(
        seg: ManagedSegment,
        tid: Tid,
    ): StackSlotReadResult {
        val slotIndex = findSlotIndex(seg, tid) ?: return StackSlotReadResult.Unknown
        return readAndDecodeSlot(seg, tid, slotIndex)
    }

    private fun readSaturationStats(seg: ManagedSegment): StackSlotSaturationStats {
        val base = ShmRegionLayout.DICT_HDR_OFF
        return StackSlotSaturationStats(
            slotOverflows = seg.readIntAcquire(base + JvmtiStackSlotReader.DICT_SLOT_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictEntryOverflows = seg.readIntAcquire(base + JvmtiStackSlotReader.DICT_ENTRY_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            dictStringOverflows = seg.readIntAcquire(base + JvmtiStackSlotReader.DICT_STRING_OVERFLOW_OFFSET).toLong() and UINT32_MASK,
            truncatedFrames = seg.readIntAcquire(base + JvmtiStackSlotReader.DICT_TRUNCATED_FRAME_OFFSET).toLong() and UINT32_MASK,
        )
    }

    private fun findSlotIndex(
        seg: ManagedSegment,
        tid: Tid,
    ): Int? {
        val cached = slotIndexByTid[tid.value]
        if (cached != null && cached in 0 until ShmRegionLayout.MAX_SLOTS) {
            val slotOff = ShmRegionLayout.SLOTS_OFF + cached.toLong() * ShmRegionLayout.SLOT_STRIDE.toLong()
            if (seg.readIntAcquire(slotOff + JvmtiStackSlotReader.SLOT_TID_OFFSET) == tid.value) {
                return cached
            }
            slotIndexByTid.remove(tid.value)
        }
        val highWaterRaw =
            seg.readIntAcquire(ShmRegionLayout.TIDS_DIR_OFF + JvmtiStackSlotReader.TID_DIR_HIGH_WATER_OFFSET).toLong() and UINT32_MASK
        val limit = minOf(highWaterRaw, ShmRegionLayout.MAX_SLOTS.toLong()).toInt()
        for (i in 0 until limit) {
            val entryOff = ShmRegionLayout.TIDS_DIR_OFF + JvmtiStackSlotReader.TID_DIR_TIDS_OFFSET + i.toLong() * Int.SIZE_BYTES.toLong()
            if (seg.readIntAcquire(entryOff) == tid.value) {
                return i
            }
        }
        return null
    }

    private fun readAndDecodeSlot(
        seg: ManagedSegment,
        tid: Tid,
        slotIndex: Int,
    ): StackSlotReadResult {
        val slotOff = ShmRegionLayout.SLOTS_OFF + slotIndex.toLong() * ShmRegionLayout.SLOT_STRIDE.toLong()
        val localBuf = ByteArray(JvmtiStackSlotReader.SLOT_BYTES)
        repeat(MAX_SEQLOCK_RETRIES_V4 + 1) {
            val seq1 = seg.readLongAcquire(slotOff + JvmtiStackSlotReader.SLOT_SEQ_OFFSET)
            if ((seq1 and 1L) != 0L) {
                return@repeat
            }
            ManagedSegment.copy(seg, slotOff, localBuf, 0, JvmtiStackSlotReader.SLOT_BYTES)
            memoryLoadLoadFence()
            val seq2 = seg.readLongAcquire(slotOff + JvmtiStackSlotReader.SLOT_SEQ_OFFSET)
            if (seq1 != seq2) {
                return@repeat
            }
            val buf = ByteBuffer.wrap(localBuf).order(ByteOrder.LITTLE_ENDIAN)
            if (buf.getInt(JvmtiStackSlotReader.SLOT_TID_OFFSET) != tid.value) {
                slotIndexByTid.remove(tid.value)
                return StackSlotReadResult.Unknown
            }
            val decoded = decodeStableSlot(seg, buf)
            if (decoded is StackSlotReadResult.Captured || decoded is StackSlotReadResult.VirtualThreadUnsupported) {
                slotIndexByTid[tid.value] = slotIndex
            }
            return decoded
        }
        return StackSlotReadResult.TornOrUnavailable("seqlock torn after retry")
    }

    private fun decodeStableSlot(
        seg: ManagedSegment,
        buf: ByteBuffer,
    ): StackSlotReadResult {
        val flags = buf.getInt(JvmtiStackSlotReader.SLOT_FLAGS_OFFSET)
        val depth = buf.getInt(JvmtiStackSlotReader.SLOT_DEPTH_OFFSET)
        val bindingKind = SlotBindingKind.fromRaw(buf.getInt(JvmtiStackSlotReader.SLOT_BINDING_KIND_OFFSET))
        val primaryOperand = buf.getLong(JvmtiStackSlotReader.SLOT_PRIMARY_OPERAND_OFFSET)
        val rejectFlags =
            JvmtiStackSlotReader.MW_SLOT_FLAG_CAPTURE_FAILED or
                JvmtiStackSlotReader.MW_SLOT_FLAG_GENERATION_INVALID or
                JvmtiStackSlotReader.MW_SLOT_FLAG_TRUNCATED or
                JvmtiStackSlotReader.MW_SLOT_FLAG_DICT_OVERFLOW
        val hasOverflowOrTruncation =
            (flags and (JvmtiStackSlotReader.MW_SLOT_FLAG_TRUNCATED or JvmtiStackSlotReader.MW_SLOT_FLAG_DICT_OVERFLOW)) != 0
        return when {
            (flags and JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE) == 0 -> StackSlotReadResult.Unknown
            (flags and JvmtiStackSlotReader.MW_SLOT_FLAG_VIRTUAL_THREAD) != 0 -> StackSlotReadResult.VirtualThreadUnsupported
            (flags and rejectFlags) != 0 -> StackSlotReadResult.TornOrUnavailable("slot flags=0x${flags.toUInt().toString(HEX_RADIX)}")
            depth < 0 || depth > JvmtiStackSlotReader.MAX_FRAMES -> StackSlotReadResult.TornOrUnavailable("invalid depth=$depth")
            else -> decodeFrames(seg, buf, depth, bindingKind, primaryOperand, hasOverflowOrTruncation)
        }
    }

    private fun decodeFrames(
        seg: ManagedSegment,
        buf: ByteBuffer,
        depth: Int,
        bindingKind: SlotBindingKind,
        primaryOperand: Long,
        hasOverflowOrTruncation: Boolean,
    ): StackSlotReadResult {
        val frames = ArrayList<StackSlotFrame>(depth)
        for (i in 0 until depth) {
            val frameOffset = JvmtiStackSlotReader.SLOT_FRAMES_OFFSET + i * JvmtiStackSlotReader.FRAME_BYTES
            val methodEntryId = buf.getInt(frameOffset)
            val bci = buf.getInt(frameOffset + Int.SIZE_BYTES)
            val dictEntry =
                when (val resolved = resolveDictEntry(seg, methodEntryId)) {
                    is DictResolveOutcome.Failed -> return StackSlotReadResult.TornOrUnavailable(resolved.reason)
                    is DictResolveOutcome.Found -> resolved.entry
                }
            frames.add(
                StackSlotFrame(
                    StackSlotBootstrapCodec.normalizeOwnerClassName(dictEntry.owner),
                    dictEntry.name,
                    dictEntry.descriptor,
                    bci,
                ),
            )
        }
        return StackSlotReadResult.Captured(
            frames,
            buf.getLong(JvmtiStackSlotReader.SLOT_INVOCATION_ID_OFFSET),
            bindingKind,
            primaryOperand,
            hasOverflowOrTruncation,
        )
    }

    private fun resolveDictEntry(
        seg: ManagedSegment,
        methodEntryId: Int,
    ): DictResolveOutcome =
        when {
            methodEntryId < 0 || methodEntryId >= ShmRegionLayout.MAX_DICT_ENTRIES ->
                DictResolveOutcome.Failed("dictionary entry unavailable for id=$methodEntryId")
            else ->
                dictEntryCache[methodEntryId]?.let(DictResolveOutcome::Found)
                    ?: resolveDictEntryUncached(seg, methodEntryId)
        }

    private fun resolveDictEntryUncached(
        seg: ManagedSegment,
        methodEntryId: Int,
    ): DictResolveOutcome {
        val entryCount = seg.readIntAcquire(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET).toLong() and UINT32_MASK
        val stringBytesUsed =
            seg.readIntAcquire(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET).toLong() and UINT32_MASK
        val headerError = validateDictBounds(methodEntryId, entryCount, stringBytesUsed)
        if (headerError != null) return DictResolveOutcome.Failed(headerError)

        val decoded = decodeDictEntry(seg, methodEntryId, stringBytesUsed)
        if (decoded is DictResolveOutcome.Found) {
            dictEntryCache[methodEntryId] = decoded.entry
        }
        return decoded
    }

    private fun validateDictBounds(
        methodEntryId: Int,
        entryCount: Long,
        stringBytesUsed: Long,
    ): String? =
        when {
            entryCount > ShmRegionLayout.MAX_DICT_ENTRIES.toLong() -> "dictionary entry count exceeds limit: $entryCount"
            stringBytesUsed > ShmRegionLayout.MAX_DICT_STRING_BYTES -> "dictionary string bytes exceed limit: $stringBytesUsed"
            methodEntryId.toLong() >= entryCount -> "dictionary entry out of bounds for id=$methodEntryId"
            else -> null
        }

    private fun decodeDictEntry(
        seg: ManagedSegment,
        methodEntryId: Int,
        stringBytesUsed: Long,
    ): DictResolveOutcome {
        val entryBuf = ByteArray(ShmRegionLayout.DICT_ENTRY_STRIDE)
        val entryOff = ShmRegionLayout.DICT_ENTRIES_OFF + methodEntryId.toLong() * ShmRegionLayout.DICT_ENTRY_STRIDE.toLong()
        ManagedSegment.copy(seg, entryOff, entryBuf, 0, ShmRegionLayout.DICT_ENTRY_STRIDE)
        val eb = ByteBuffer.wrap(entryBuf).order(ByteOrder.LITTLE_ENDIAN)
        val owner = readBoundedDictString(seg, stringBytesUsed, eb.getInt(ENTRY_OWNER_OFF_OFFSET), eb.getShort(ENTRY_OWNER_LEN_OFFSET))
        val name = readBoundedDictString(seg, stringBytesUsed, eb.getInt(ENTRY_NAME_OFF_OFFSET), eb.getShort(ENTRY_NAME_LEN_OFFSET))
        val desc = readBoundedDictString(seg, stringBytesUsed, eb.getInt(ENTRY_DESC_OFF_OFFSET), eb.getShort(ENTRY_DESC_LEN_OFFSET))
        return when {
            owner == null -> DictResolveOutcome.Failed("dictionary owner string invalid for id=$methodEntryId")
            name == null -> DictResolveOutcome.Failed("dictionary name string invalid for id=$methodEntryId")
            desc == null -> DictResolveOutcome.Failed("dictionary descriptor string invalid for id=$methodEntryId")
            else -> DictResolveOutcome.Found(DictEntry(owner, name, desc))
        }
    }

    private fun readBoundedDictString(
        seg: ManagedSegment,
        stringBytesUsed: Long,
        rawOffset: Int,
        rawLength: Short,
    ): String? {
        val offset = rawOffset.toLong() and UINT32_MASK
        val length = rawLength.toInt() and UINT16_MASK
        val valid =
            length in 1..ShmRegionLayout.MAX_DICT_STRING_SLICE_BYTES &&
                offset >= 0L &&
                offset + length.toLong() <= stringBytesUsed
        return if (!valid) {
            null
        } else {
            val slice = ByteArray(length)
            ManagedSegment.copy(seg, ShmRegionLayout.DICT_STRINGS_OFF + offset, slice, 0, length)
            StackSlotBootstrapCodec.decodeStrictUtf8(slice)?.takeIf(StackSlotBootstrapCodec::isValidDictString)
        }
    }

    private companion object {
        private const val MAX_SEQLOCK_RETRIES_V4: Int = 2
        private const val HEX_RADIX: Int = 16
        private const val UINT16_MASK: Int = 0xFFFF
        private const val UINT32_MASK: Long = 0xFFFF_FFFFL
        private const val ENTRY_OWNER_OFF_OFFSET: Int = 0
        private const val ENTRY_OWNER_LEN_OFFSET: Int = 4
        private const val ENTRY_NAME_OFF_OFFSET: Int = 8
        private const val ENTRY_NAME_LEN_OFFSET: Int = 12
        private const val ENTRY_DESC_LEN_OFFSET: Int = 14
        private const val ENTRY_DESC_OFF_OFFSET: Int = 16
    }
}
