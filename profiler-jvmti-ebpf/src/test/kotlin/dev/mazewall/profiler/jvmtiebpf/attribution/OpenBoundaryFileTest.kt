package dev.mazewall.profiler.jvmtiebpf.attribution

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class OpenBoundaryFileTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `decodes header, open0, openat0, and legacy records`() {
        val bytes =
            encodeFile(
                session = 0x4d5aL,
                capacity = OpenBoundaryFile.MAX_CAPACITY,
                records =
                    listOf(
                        encodeRecord(
                            commit = 3,
                            invocationId = 10L,
                            ordinal = 1L,
                            pid = 100,
                            tid = 101,
                            flags = 0x42,
                            mode = 0x1a4,
                            result = 7,
                            path = "/tmp/first",
                            executionId = 200L,
                            binding = 1,
                            dirfd = -1,
                        ),
                        encodeRecord(
                            commit = 3,
                            invocationId = 11L,
                            ordinal = 2L,
                            pid = 100,
                            tid = 102,
                            flags = 0,
                            mode = 0,
                            result = 8,
                            path = "/tmp/second",
                            executionId = 201L,
                            binding = 2,
                            dirfd = -100,
                        ),
                        encodeRecord(
                            commit = 1,
                            invocationId = 12L,
                            ordinal = 3L,
                            pid = 100,
                            tid = 103,
                            flags = 0,
                            mode = 0,
                            result = 99,
                            path = "/tmp/legacy",
                            executionId = 202L,
                            binding = 0,
                            dirfd = 0,
                        ),
                        ByteArray(OpenBoundaryFile.RECORD_SIZE),
                    ),
                attempted = 5L,
                reserved = 4L,
                entered = 3L,
                returned = 2L,
                overflow = 1L,
            )
        val path = tempDir.resolve("calls.mzob")
        Files.write(path, bytes)

        val contents = OpenBoundaryFile.read(path)
        assertEquals(0x4d5aL, contents.header.session)
        assertEquals(OpenBoundaryFile.MAX_CAPACITY, contents.header.capacity)
        assertEquals(5L, contents.header.attempted)
        assertEquals(4L, contents.header.reserved)
        assertEquals(3L, contents.header.entered)
        assertEquals(2L, contents.header.returned)
        assertEquals(1L, contents.header.overflow)
        assertTrue(contents.header.producerClosed)
        assertEquals(1, contents.unpublishedSlots)
        assertEquals(3, contents.records.size)

        val open0 = contents.records[0]
        assertEquals(OpenBoundaryFile.Commit.RETURNED, open0.commit)
        assertEquals(OpenBoundaryFile.Binding.OPEN0, open0.binding)
        assertNull(open0.dirfd)
        assertEquals(InvocationId(10L), open0.invocationId)
        assertEquals(ExecutionId(200L), open0.executionId)
        assertEquals("/tmp/first", open0.path)
        assertEquals(0x42, open0.flags)
        assertEquals(0x1a4, open0.mode)
        assertEquals(7, open0.result)

        val openat0 = contents.records[1]
        assertEquals(OpenBoundaryFile.Binding.OPENAT0, openat0.binding)
        assertEquals(-100, openat0.dirfd)
        assertEquals("/tmp/second", openat0.path)
        assertEquals(8, openat0.result)

        val legacy = contents.records[2]
        assertEquals(OpenBoundaryFile.Commit.ENTRY_ONLY, legacy.commit)
        assertEquals(OpenBoundaryFile.Binding.OPEN0, legacy.binding)
        assertNull(legacy.dirfd)
        assertNull(legacy.result)
        assertNull(legacy.returnNanos)
        assertFalse(legacy.failures.clock)
    }

    @Test
    fun `rejects truncated, malformed, and out-of-bounds files`() {
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(ByteArray(127)) }

        val badMagic = encodeFile(records = emptyList()).also { it[0] = 'X'.code.toByte() }
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badMagic) }

        val badVersion = encodeFile(records = emptyList()).also { it[4] = 2 }
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badVersion) }

        val badCapacity = encodeFile(capacity = OpenBoundaryFile.MAX_CAPACITY + 1, records = emptyList())
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badCapacity) }

        val nonZeroHeaderReserved = encodeFile(records = emptyList()).also { it[104] = 1 }
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(nonZeroHeaderReserved) }

        val mismatchedSize = encodeFile(records = emptyList(), reserved = 1L)
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(mismatchedSize) }

        val badBinding =
            encodeFile(records = listOf(encodeRecord(binding = 6, dirfd = -1)))
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badBinding) }

        val open0WithDirfd =
            encodeFile(records = listOf(encodeRecord(binding = 1, dirfd = -100)))
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(open0WithDirfd) }

        val badCommit =
            encodeFile(records = listOf(encodeRecord(commit = 2)))
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badCommit) }

        val badFailureBit =
            encodeFile(records = listOf(encodeRecord(failures = 0x10)))
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(badFailureBit) }

        val nonZeroTail =
            encodeFile(records = listOf(encodeRecord().also { it[370] = 1 }))
        assertThrows(IllegalArgumentException::class.java) { OpenBoundaryFile.decode(nonZeroTail) }
    }

    @Test
    fun `decodes fis, fos, and raf bindings with -1 or AT_FDCWD dirfd`() {
        val bytes =
            encodeFile(
                records =
                    listOf(
                        encodeRecord(invocationId = 20L, ordinal = 1L, path = "/tmp/fis", binding = 3, dirfd = -100, flags = 0, mode = 0),
                        encodeRecord(invocationId = 21L, ordinal = 2L, path = "/tmp/fos", binding = 4, dirfd = -1, flags = 0x241, mode = 0x1b6),
                        encodeRecord(invocationId = 22L, ordinal = 3L, path = "/tmp/raf", binding = 5, dirfd = -100, flags = 0x42, mode = 0x1b6),
                    ),
            )
        val contents = OpenBoundaryFile.decode(bytes)
        assertEquals(3, contents.records.size)
        assertEquals(OpenBoundaryFile.Binding.FIS_OPEN0, contents.records[0].binding)
        assertEquals(OpenBoundaryFile.Binding.FOS_OPEN0, contents.records[1].binding)
        assertEquals(OpenBoundaryFile.Binding.RAF_OPEN0, contents.records[2].binding)
    }

    @Test
    fun `invalid UTF-8 path decodes to null instead of throwing`() {
        val record = encodeRecord(path = null)
        val buffer = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        buffer.putInt(84, 3)
        record[96] = 0xFF.toByte()
        record[97] = 0xFE.toByte()
        record[98] = 0
        val contents = OpenBoundaryFile.decode(encodeFile(records = listOf(record)))
        assertEquals(1, contents.records.size)
        assertNull(contents.records[0].path)
    }

    private fun encodeFile(
        session: Long = 0x4d5aL,
        capacity: Int = 16,
        records: List<ByteArray>,
        attempted: Long = records.size.toLong(),
        reserved: Long = records.size.toLong(),
        entered: Long = records.size.toLong(),
        returned: Long = records.size.toLong(),
        overflow: Long = 0L,
        producerClosed: Boolean = true,
    ): ByteArray {
        val out = ByteArray(OpenBoundaryFile.HEADER_SIZE + records.size * OpenBoundaryFile.RECORD_SIZE)
        val buffer = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        "MZOB".toByteArray(StandardCharsets.US_ASCII).copyInto(out, 0)
        buffer.putShort(4, OpenBoundaryFile.VERSION.toShort())
        buffer.putShort(6, OpenBoundaryFile.HEADER_SIZE.toShort())
        buffer.putInt(8, OpenBoundaryFile.RECORD_SIZE)
        buffer.putInt(12, capacity)
        buffer.putLong(16, session)
        buffer.putLong(24, attempted)
        buffer.putLong(32, reserved)
        buffer.putLong(40, entered)
        buffer.putLong(48, returned)
        buffer.putLong(56, overflow)
        buffer.putLong(88, if (producerClosed) 1L else 0L)
        buffer.putLong(96, 100L)
        records.forEachIndexed { index, record ->
            record.copyInto(out, OpenBoundaryFile.HEADER_SIZE + index * OpenBoundaryFile.RECORD_SIZE)
        }
        return out
    }

    private fun encodeRecord(
        commit: Int = 3,
        failures: Int = 0,
        invocationId: Long = 1L,
        ordinal: Long = 1L,
        pid: Int = 100,
        tid: Int = 101,
        flags: Int = 0,
        mode: Int = 0,
        result: Int = 3,
        path: String? = "/tmp/file",
        executionId: Long = 200L,
        binding: Int = 2,
        dirfd: Int = -100,
    ): ByteArray {
        val record = ByteArray(OpenBoundaryFile.RECORD_SIZE)
        val buffer = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        buffer.putInt(0, commit)
        buffer.putInt(4, failures)
        buffer.putLong(8, invocationId)
        buffer.putLong(16, ordinal)
        buffer.putInt(24, pid)
        buffer.putInt(28, tid)
        buffer.putLong(32, 1000L)
        buffer.putLong(40, 1100L)
        buffer.putLong(48, 1200L)
        buffer.putLong(56, if (commit == 3) 1300L else 0L)
        buffer.putInt(72, flags)
        buffer.putInt(76, mode)
        buffer.putInt(80, if (commit == 3) result else 0)
        if (path != null) {
            val encoded = path.toByteArray(StandardCharsets.UTF_8)
            buffer.putInt(84, encoded.size + 1)
            encoded.copyInto(record, 96)
        }
        buffer.putInt(88, 1)
        buffer.putLong(352, executionId)
        buffer.putInt(360, binding)
        buffer.putInt(364, dirfd)
        return record
    }
}
