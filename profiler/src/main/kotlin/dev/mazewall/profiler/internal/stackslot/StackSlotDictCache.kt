package dev.mazewall.profiler.internal.stackslot

import java.nio.ByteBuffer
import java.nio.ByteOrder

internal sealed interface VmReadOutcome {
    data class Data(
        val bytes: ByteArray,
    ) : VmReadOutcome

    data object Unavailable : VmReadOutcome

    data class Failed(
        val reason: String,
    ) : VmReadOutcome
}

internal data class DictEntry(
    val owner: String,
    val name: String,
    val descriptor: String,
)

internal sealed interface DictResolveOutcome {
    data class Found(
        val entry: DictEntry,
    ) : DictResolveOutcome

    data class Failed(
        val reason: String,
    ) : DictResolveOutcome
}

/**
 * Coalesced, monotonic incremental cache for the target's append-only `mw_stack_dict_v1` table (ABI v3).
 *
 * On a cache miss for [methodEntryId] beyond the cached entry count, refreshes the remote dictionary header once,
 * pulls only newly appended entry and string deltas in single contiguous reads, and decodes entries locally.
 */
internal class StackSlotDictCache {
    private class CacheSnapshot(
        val entryCount: Int = 0,
        val entryBytes: ByteArray = ByteArray(0),
        val stringBytes: Int = 0,
        val stringBuffer: ByteArray = ByteArray(0),
        val decodedEntries: HashMap<Int, DictEntry> = HashMap(),
    )

    private var snapshot = CacheSnapshot()

    @Synchronized
    fun resolve(
        methodEntryId: Int,
        header: BootstrapHeader,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DictResolveOutcome =
        when {
            methodEntryId < 0 || methodEntryId >= JvmtiStackSlotReader.MAX_DICT_ENTRIES ->
                DictResolveOutcome.Failed("dictionary entry unavailable for id=$methodEntryId")
            else -> snapshot.decodedEntries[methodEntryId]?.let(DictResolveOutcome::Found) ?: resolveUncached(methodEntryId, header, readBytesFn)
        }

    private fun resolveUncached(
        methodEntryId: Int,
        header: BootstrapHeader,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DictResolveOutcome {
        val refreshError =
            if (methodEntryId >= snapshot.entryCount) refresh(header, methodEntryId, readBytesFn) else null
        return refreshError ?: decodeAndCache(methodEntryId)
    }

    private fun decodeAndCache(methodEntryId: Int): DictResolveOutcome {
        val decoded = decodeLocalEntry(methodEntryId)
        if (decoded is DictResolveOutcome.Found) {
            snapshot.decodedEntries[methodEntryId] = decoded.entry
        }
        return decoded
    }

    private fun refresh(
        header: BootstrapHeader,
        methodEntryId: Int,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DictResolveOutcome.Failed? =
        when (val read = readBytesFn(header.dictAddr, JvmtiStackSlotReader.DICT_HEADER_BYTES)) {
            is VmReadOutcome.Failed -> DictResolveOutcome.Failed(read.reason)
            VmReadOutcome.Unavailable -> DictResolveOutcome.Failed("dictionary header unavailable")
            is VmReadOutcome.Data -> processHeaderBytes(read.bytes, header, methodEntryId, readBytesFn)
        }

    private fun processHeaderBytes(
        headerBytes: ByteArray,
        header: BootstrapHeader,
        methodEntryId: Int,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DictResolveOutcome.Failed? {
        if (headerBytes.size != JvmtiStackSlotReader.DICT_HEADER_BYTES) {
            return DictResolveOutcome.Failed("dictionary header truncated")
        }
        val hBuf = ByteBuffer.wrap(headerBytes).order(ByteOrder.LITTLE_ENDIAN)
        val entryCount = hBuf.getInt(JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET).toLong() and UINT32_MASK
        val stringBytesUsed = hBuf.getInt(JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET).toLong() and UINT32_MASK
        val headerError = validateHeaderBounds(entryCount, stringBytesUsed, methodEntryId)
        return if (headerError != null) {
            DictResolveOutcome.Failed(headerError)
        } else {
            pullDeltas(header, entryCount.toInt(), stringBytesUsed.toInt(), readBytesFn)
        }
    }

    private fun validateHeaderBounds(
        entryCount: Long,
        stringBytesUsed: Long,
        methodEntryId: Int,
    ): String? {
        val current = snapshot
        return when {
            entryCount > JvmtiStackSlotReader.MAX_DICT_ENTRIES.toLong() -> "dictionary entry count exceeds limit: $entryCount"
            stringBytesUsed > JvmtiStackSlotReader.MAX_DICT_STRING_BYTES -> "dictionary string bytes exceed limit: $stringBytesUsed"
            entryCount < current.entryCount.toLong() -> "dictionary entry count regressed: $entryCount < ${current.entryCount}"
            stringBytesUsed < current.stringBytes.toLong() -> "dictionary string bytes regressed: $stringBytesUsed < ${current.stringBytes}"
            methodEntryId.toLong() >= entryCount -> "dictionary entry out of bounds for id=$methodEntryId"
            else -> null
        }
    }

    private fun pullDeltas(
        header: BootstrapHeader,
        targetEntryCount: Int,
        targetStringBytes: Int,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DictResolveOutcome.Failed? {
        val current = snapshot
        val entryDelta =
            if (targetEntryCount > current.entryCount) {
                val offset = current.entryCount * JvmtiStackSlotReader.DICT_ENTRY_BYTES
                val len = (targetEntryCount - current.entryCount) * JvmtiStackSlotReader.DICT_ENTRY_BYTES
                when (val r = readExact(header.dictAddr + JvmtiStackSlotReader.DICT_ENTRIES_OFFSET + offset.toLong(), len, "entries", readBytesFn)) {
                    is DeltaRead.Failed -> return DictResolveOutcome.Failed(r.reason)
                    is DeltaRead.Bytes -> r.data
                }
            } else {
                null
            }
        val stringDelta =
            if (targetStringBytes > current.stringBytes) {
                val len = targetStringBytes - current.stringBytes
                when (
                    val r =
                        readExact(
                            header.dictAddr + JvmtiStackSlotReader.DICT_STRINGS_OFFSET + current.stringBytes.toLong(),
                            len,
                            "strings",
                            readBytesFn,
                        )
                ) {
                    is DeltaRead.Failed -> return DictResolveOutcome.Failed(r.reason)
                    is DeltaRead.Bytes -> r.data
                }
            } else {
                null
            }
        commitDeltas(entryDelta, targetEntryCount, stringDelta, targetStringBytes)
        return null
    }

    private fun commitDeltas(
        entryDelta: ByteArray?,
        targetEntryCount: Int,
        stringDelta: ByteArray?,
        targetStringBytes: Int,
    ) {
        val current = snapshot
        val nextEntryBytes =
            if (entryDelta != null) {
                val destOffset = current.entryCount * JvmtiStackSlotReader.DICT_ENTRY_BYTES
                val requiredBytes = targetEntryCount * JvmtiStackSlotReader.DICT_ENTRY_BYTES
                val maxEntryBytes = JvmtiStackSlotReader.MAX_DICT_ENTRIES * JvmtiStackSlotReader.DICT_ENTRY_BYTES
                val grown = growBuffer(current.entryBytes, requiredBytes, maxEntryBytes)
                System.arraycopy(entryDelta, 0, grown, destOffset, entryDelta.size)
                grown
            } else {
                current.entryBytes
            }
        val nextStringBuffer =
            if (stringDelta != null) {
                val maxStringBytes = JvmtiStackSlotReader.MAX_DICT_STRING_BYTES.toInt()
                val grown = growBuffer(current.stringBuffer, targetStringBytes, maxStringBytes)
                System.arraycopy(stringDelta, 0, grown, current.stringBytes, stringDelta.size)
                grown
            } else {
                current.stringBuffer
            }
        snapshot =
            CacheSnapshot(
                entryCount = if (entryDelta != null) targetEntryCount else current.entryCount,
                entryBytes = nextEntryBytes,
                stringBytes = if (stringDelta != null) targetStringBytes else current.stringBytes,
                stringBuffer = nextStringBuffer,
                decodedEntries = current.decodedEntries,
            )
    }

    private fun decodeLocalEntry(methodEntryId: Int): DictResolveOutcome {
        val eOff = methodEntryId * JvmtiStackSlotReader.DICT_ENTRY_BYTES
        val eBuf = ByteBuffer.wrap(snapshot.entryBytes).order(ByteOrder.LITTLE_ENDIAN)
        val owner = decodeLocalString(eBuf.getInt(eOff + ENTRY_OWNER_OFF_OFFSET), eBuf.getShort(eOff + ENTRY_OWNER_LEN_OFFSET))
        val name = decodeLocalString(eBuf.getInt(eOff + ENTRY_NAME_OFF_OFFSET), eBuf.getShort(eOff + ENTRY_NAME_LEN_OFFSET))
        val desc = decodeLocalString(eBuf.getInt(eOff + ENTRY_DESC_OFF_OFFSET), eBuf.getShort(eOff + ENTRY_DESC_LEN_OFFSET))
        return when (owner) {
            is StringSliceOutcome.Failed -> DictResolveOutcome.Failed(owner.reason)
            is StringSliceOutcome.Value ->
                when (name) {
                    is StringSliceOutcome.Failed -> DictResolveOutcome.Failed(name.reason)
                    is StringSliceOutcome.Value ->
                        when (desc) {
                            is StringSliceOutcome.Failed -> DictResolveOutcome.Failed(desc.reason)
                            is StringSliceOutcome.Value -> DictResolveOutcome.Found(DictEntry(owner.text, name.text, desc.text))
                        }
                }
        }
    }

    private fun decodeLocalString(
        rawOffset: Int,
        rawLength: Short,
    ): StringSliceOutcome {
        val current = snapshot
        val offset = rawOffset.toLong() and UINT32_MASK
        val length = rawLength.toInt() and UINT16_MASK
        val validRange = offset >= 0L && offset + length.toLong() <= current.stringBytes.toLong()
        return when {
            !validRange -> StringSliceOutcome.Failed("dictionary string offset out of bounds")
            length == 0 -> StringSliceOutcome.Failed("dictionary string empty or contains control characters")
            else -> {
                val slice = current.stringBuffer.copyOfRange(offset.toInt(), offset.toInt() + length)
                val decoded = StackSlotBootstrapCodec.decodeStrictUtf8(slice)
                when {
                    decoded == null -> StringSliceOutcome.Failed("dictionary string invalid utf-8")
                    !StackSlotBootstrapCodec.isValidDictString(decoded) ->
                        StringSliceOutcome.Failed("dictionary string empty or contains control characters")
                    else -> StringSliceOutcome.Value(decoded)
                }
            }
        }
    }

    private fun readExact(
        addr: Long,
        len: Int,
        label: String,
        readBytesFn: (remoteAddr: Long, len: Int) -> VmReadOutcome,
    ): DeltaRead =
        when (val read = readBytesFn(addr, len)) {
            is VmReadOutcome.Failed -> DeltaRead.Failed(read.reason)
            VmReadOutcome.Unavailable -> DeltaRead.Failed("dictionary $label unavailable")
            is VmReadOutcome.Data ->
                if (read.bytes.size == len) DeltaRead.Bytes(read.bytes) else DeltaRead.Failed("dictionary $label truncated")
        }

    private fun growBuffer(
        current: ByteArray,
        required: Int,
        maxCap: Int,
    ): ByteArray {
        if (current.size >= required) return current
        val doubled = current.size.toLong() * 2L
        val target = minOf(maxOf(required.toLong(), doubled), maxCap.toLong()).toInt()
        return current.copyOf(target)
    }

    private sealed interface DeltaRead {
        data class Bytes(
            val data: ByteArray,
        ) : DeltaRead

        data class Failed(
            val reason: String,
        ) : DeltaRead
    }

    private sealed interface StringSliceOutcome {
        data class Value(
            val text: String,
        ) : StringSliceOutcome

        data class Failed(
            val reason: String,
        ) : StringSliceOutcome
    }

    private companion object {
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
