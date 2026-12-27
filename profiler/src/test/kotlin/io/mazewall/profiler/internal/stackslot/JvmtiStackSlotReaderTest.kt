package io.mazewall.profiler.internal.stackslot

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.internal.engine.ProfilerMemoryReader
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertIs

class JvmtiStackSlotReaderTest {
    private class FakeMemoryReader : ProfilerMemoryReader {
        private val regions = ArrayList<Pair<Long, ByteArray>>()
        private val readHooks = HashMap<Long, (Int) -> ByteArray?>()

        fun map(
            addr: Long,
            bytes: ByteArray,
        ) {
            regions.add(addr to bytes)
        }

        fun hook(
            addr: Long,
            fn: (Int) -> ByteArray?,
        ) {
            readHooks[addr] = fn
        }

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? {
            readHooks[remoteAddr]?.let { return it(len) }
            for ((base, data) in regions) {
                if (remoteAddr >= base && remoteAddr + len <= base + data.size) {
                    val off = (remoteAddr - base).toInt()
                    return data.copyOfRange(off, off + len)
                }
            }
            return null
        }
    }

    private fun writeBootstrap(
        dir: Path,
        slotsAddr: Long = SLOTS_ADDR,
        dictAddr: Long = DICT_ADDR,
        maxSlots: Int = 4,
    ): Path {
        val path = dir.resolve("bootstrap.mwss")
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.BOOTSTRAP_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, JvmtiStackSlotReader.BOOTSTRAP_MAGIC)
        buf.putInt(4, JvmtiStackSlotReader.BOOTSTRAP_VERSION)
        buf.putInt(8, 1234)
        buf.putInt(12, maxSlots)
        buf.putLong(16, slotsAddr)
        buf.putLong(24, dictAddr)
        buf.putInt(32, JvmtiStackSlotReader.SLOT_BYTES)
        buf.putInt(36, JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        buf.putLong(40, 1L)
        Files.write(path, buf.array())
        return path
    }

    private fun buildSlot(
        seq: Long,
        tid: Int,
        flags: Int,
        invocationId: Long = 42L,
        frames: List<Pair<Int, Int>> = emptyList(),
    ): ByteArray {
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.SLOT_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putLong(JvmtiStackSlotReader.SLOT_SEQ_OFFSET, seq)
        buf.putInt(JvmtiStackSlotReader.SLOT_TID_OFFSET, tid)
        buf.putInt(JvmtiStackSlotReader.SLOT_FLAGS_OFFSET, flags)
        buf.putLong(JvmtiStackSlotReader.SLOT_INVOCATION_ID_OFFSET, invocationId)
        buf.putLong(JvmtiStackSlotReader.SLOT_SYMBOL_GEN_OFFSET, 1L)
        buf.putInt(JvmtiStackSlotReader.SLOT_BINDING_KIND_OFFSET, 2)
        buf.putInt(JvmtiStackSlotReader.SLOT_DEPTH_OFFSET, frames.size)
        frames.forEachIndexed { index, (methodId, bci) ->
            val off = JvmtiStackSlotReader.SLOT_FRAMES_OFFSET + index * JvmtiStackSlotReader.FRAME_BYTES
            buf.putInt(off, methodId)
            buf.putInt(off + 4, bci)
        }
        return buf.array()
    }

    private fun buildDict(entries: List<Triple<String, String, String>>): ByteArray {
        val data = ByteArray(JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        var strPos = 0
        entries.forEachIndexed { id, (owner, name, desc) ->
            val ownerBytes = owner.toByteArray(StandardCharsets.UTF_8)
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            val descBytes = desc.toByteArray(StandardCharsets.UTF_8)
            val ownerOff = strPos
            System.arraycopy(ownerBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + ownerOff, ownerBytes.size)
            strPos += ownerBytes.size
            val nameOff = strPos
            System.arraycopy(nameBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + nameOff, nameBytes.size)
            strPos += nameBytes.size
            val descOff = strPos
            System.arraycopy(descBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + descOff, descBytes.size)
            strPos += descBytes.size

            val eOff = JvmtiStackSlotReader.DICT_ENTRIES_OFFSET.toInt() + id * JvmtiStackSlotReader.DICT_ENTRY_BYTES
            buf.putInt(eOff, ownerOff)
            buf.putShort(eOff + 4, ownerBytes.size.toShort())
            buf.putInt(eOff + 8, nameOff)
            buf.putShort(eOff + 12, nameBytes.size.toShort())
            buf.putShort(eOff + 14, descBytes.size.toShort())
            buf.putInt(eOff + 16, descOff)
        }
        buf.putInt(JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET, entries.size)
        buf.putInt(JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET, strPos)
        return data
    }

    @Test
    fun `decodes valid active slot with exact descriptor and bci`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 4L,
                tid = 99,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE,
                invocationId = 777L,
                frames = listOf(0 to -1, 1 to 12),
            ),
        )
        memory.map(
            DICT_ADDR,
            buildDict(
                listOf(
                    Triple("sun/nio/fs/UnixNativeDispatcher", "openat0", "(IJII)I"),
                    Triple("com/example/App", "read", "(Ljava/nio/file/Path;)Ljava/lang/String;"),
                ),
            ),
        )
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(99)) } }
        val captured = assertIs<StackSlotReadResult.Captured>(result)
        assertEquals(777L, captured.invocationId)
        assertEquals(
            listOf(
                StackSlotFrame("sun.nio.fs.UnixNativeDispatcher", "openat0", "(IJII)I", -1),
                StackSlotFrame("com.example.App", "read", "(Ljava/nio/file/Path;)Ljava/lang/String;", 12),
            ),
            captured.frames,
        )
    }

    @Test
    fun `returns Unknown when slot is inactive or missing`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        memory.map(SLOTS_ADDR, buildSlot(seq = 2L, tid = 55, flags = 0))
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        assertIs<StackSlotReadResult.Unknown>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(55)) } })
        assertIs<StackSlotReadResult.Unknown>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(56)) } })
    }

    @Test
    fun `returns VirtualThreadUnsupported without leaking frames`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 6L,
                tid = 88,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_VIRTUAL_THREAD,
                frames = listOf(0 to 0),
            ),
        )
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        assertIs<StackSlotReadResult.VirtualThreadUnsupported>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(88)) } })
    }

    @Test
    fun `retries once on odd seqlock then succeeds`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        val oddSlot = buildSlot(seq = 3L, tid = 44, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE)
        val evenSlot = buildSlot(seq = 4L, tid = 44, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 7))
        var reads = 0
        memory.hook(SLOTS_ADDR) { len ->
            if (len == JvmtiStackSlotReader.SLOT_BYTES) {
                reads++
                if (reads == 1) oddSlot else evenSlot
            } else {
                ByteBuffer
                    .allocate(8)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .putLong(4L)
                    .array()
            }
        }
        memory.hook(SLOTS_ADDR + JvmtiStackSlotReader.SLOT_TID_OFFSET) {
            ByteBuffer
                .allocate(4)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(44)
                .array()
        }
        memory.map(DICT_ADDR, buildDict(listOf(Triple("a/B", "m", "()V"))))
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(44)) } }
        val captured = assertIs<StackSlotReadResult.Captured>(result)
        assertEquals(1, captured.frames.size)
        assertEquals(7, captured.frames[0].bci)
    }

    @Test
    fun `returns TornOrUnavailable when seqlock stays torn after retry`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        memory.map(SLOTS_ADDR, buildSlot(seq = 5L, tid = 45, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE))
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(45)) } })
    }

    @Test
    fun `returns TornOrUnavailable on out-of-bounds dictionary offsets`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrap(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(seq = 2L, tid = 66, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 0)),
        )
        val corruptDict = ByteArray(JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        val buf = ByteBuffer.wrap(corruptDict).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET, 1)
        buf.putInt(JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET, 4)
        val eOff = JvmtiStackSlotReader.DICT_ENTRIES_OFFSET.toInt()
        buf.putInt(eOff, 0)
        buf.putShort(eOff + 4, 16) // exceeds string_bytes_used = 4
        memory.map(DICT_ADDR, corruptDict)
        val reader = JvmtiStackSlotReader(bootstrap, memory)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(66)) } })
    }

    private companion object {
        private const val SLOTS_ADDR = 0x1000_0000L
        private const val DICT_ADDR = 0x2000_0000L
    }
}
