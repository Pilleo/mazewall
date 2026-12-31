package dev.mazewall.profiler.jvmtiebpf.attribution

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class BoundaryEventFileTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `decodes valid header and unlinkat, renameat, connect, and exec records`() {
        val bytes =
            buildFile(
                session = 0x4d5aL,
                capacity = 8,
                reserved = 4L,
                entered = 4L,
                returned = 4L,
            ) {
                record(0) {
                    putInt(0, 3) // COMMIT_RETURNED
                    putLong(8, 101L)
                    putLong(16, 1L)
                    putInt(24, 100)
                    putInt(28, 101)
                    putLong(32, 1000L)
                    putLong(40, 2000L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.UNLINKAT0.wireCode)
                    putInt(60, 0)
                    putInt(64, -100)
                    putInt(68, -1)
                    putInt(72, 0)
                    putInt(84, 1)
                    putPath(112, 88, "/tmp/delete-me.txt")
                }
                record(1) {
                    putInt(0, 3)
                    putLong(8, 102L)
                    putLong(16, 2L)
                    putInt(24, 100)
                    putInt(28, 101)
                    putLong(32, 1000L)
                    putLong(40, 2000L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.RENAMEAT0.wireCode)
                    putInt(64, 5)
                    putInt(68, 6)
                    putInt(84, 1)
                    putPath(112, 88, "/tmp/old")
                    putPath(368, 92, "/tmp/new")
                }
                record(2) {
                    putInt(0, 3)
                    putLong(8, 103L)
                    putLong(16, 3L)
                    putInt(24, 100)
                    putInt(28, 101)
                    putLong(32, 1000L)
                    putLong(40, 2000L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.NET_CONNECT0.wireCode)
                    putInt(60, -2)
                    putInt(64, -1)
                    putInt(68, -1)
                    putInt(72, 8080)
                    putInt(76, BoundaryEventFile.FAMILY_IPV4)
                    putInt(80, 4)
                    putInt(84, 1)
                    put(96, byteArrayOf(127, 0, 0, 1))
                }
                record(3) {
                    putInt(0, 3)
                    putLong(8, 104L)
                    putLong(16, 4L)
                    putInt(24, 100)
                    putInt(28, 101)
                    putLong(32, 1000L)
                    putLong(40, 2000L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC.wireCode)
                    putInt(60, 4242)
                    putInt(64, -1)
                    putInt(68, -1)
                    putInt(84, 1)
                    putPath(112, 88, "/bin/echo")
                }
            }

        val path = tempDir.resolve("events.mzbe")
        Files.write(path, bytes)
        val contents = BoundaryEventFile.read(path)
        assertEquals(0x4d5aL, contents.header.session)
        assertTrue(contents.header.producerClosed)
        assertEquals(4, contents.records.size)
        assertEquals(0, contents.unpublishedSlots)

        val r0 = contents.records[0]
        assertEquals(BoundaryEventFile.Kind.UNLINKAT0, r0.kind)
        assertEquals(-100, r0.dirfd1)
        assertEquals("/tmp/delete-me.txt", r0.path1)

        val r1 = contents.records[1]
        assertEquals(BoundaryEventFile.Kind.RENAMEAT0, r1.kind)
        assertEquals(5, r1.dirfd1)
        assertEquals(6, r1.dirfd2)
        assertEquals("/tmp/old", r1.path1)
        assertEquals("/tmp/new", r1.path2)

        val r2 = contents.records[2]
        assertEquals(BoundaryEventFile.Kind.NET_CONNECT0, r2.kind)
        assertEquals(8080, r2.arg1)
        assertEquals(BoundaryEventFile.FAMILY_IPV4, r2.addrFamily)
        assertArrayEquals(byteArrayOf(127, 0, 0, 1), r2.addrBytes)

        val r3 = contents.records[3]
        assertEquals(BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC, r3.kind)
        assertEquals("/bin/echo", r3.path1)
        assertEquals(4242, r3.result)
    }

    @Test
    fun `decodes exec args block, truncation flag, sockType, and unix domain records`() {
        val argBlock = "echo\u0000hello\u0000world\u0000".toByteArray(StandardCharsets.UTF_8)
        val truncatedBlock = ("arg0\u0000" + "x".repeat(251)).toByteArray(StandardCharsets.UTF_8)
        val bytes =
            buildFile(session = 0x4d5aL, capacity = 8, reserved = 5L, entered = 5L, returned = 5L) {
                record(0) {
                    putInt(0, 3)
                    putLong(8, 201L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC.wireCode)
                    putInt(68, 0) // not truncated
                    putInt(72, 3) // argc
                    putInt(84, 1)
                    putPath(112, 88, "/bin/echo")
                    putInt(92, argBlock.size)
                    put(368, argBlock)
                }
                record(1) {
                    putInt(0, 3)
                    putLong(8, 202L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC.wireCode)
                    putInt(68, 1) // truncated
                    putInt(72, 2) // argc
                    putInt(84, 1)
                    putPath(112, 88, "/bin/long")
                    putInt(92, truncatedBlock.size)
                    put(368, truncatedBlock)
                }
                record(2) {
                    putInt(0, 3)
                    putLong(8, 203L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.NET_CONNECT0.wireCode)
                    putInt(68, 2) // SOCK_DGRAM
                    putInt(72, 5353)
                    putInt(76, BoundaryEventFile.FAMILY_IPV4)
                    putInt(80, 4)
                    putInt(84, 1)
                    put(96, byteArrayOf(127, 0, 0, 1))
                }
                record(3) {
                    putInt(0, 3)
                    putLong(8, 204L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0.wireCode)
                    putInt(76, BoundaryEventFile.FAMILY_UNIX)
                    putInt(80, "/tmp/test.sock".length)
                    putInt(84, 1)
                    putPath(112, 88, "/tmp/test.sock")
                }
                record(4) {
                    putInt(0, 3)
                    putLong(8, 205L)
                    putLong(48, 10L)
                    putInt(56, BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0.wireCode)
                    putInt(76, BoundaryEventFile.FAMILY_UNIX)
                    putInt(80, 0)
                    putInt(84, 1)
                }
            }

        val decoded = BoundaryEventFile.decode(bytes)
        assertEquals(5, decoded.records.size)

        val execFull = decoded.records[0]
        assertEquals(listOf("echo", "hello", "world"), execFull.execArgs)
        assertEquals(false, execFull.execArgsTruncated)

        val execTrunc = decoded.records[1]
        assertEquals(listOf("arg0"), execTrunc.execArgs)
        assertEquals(true, execTrunc.execArgsTruncated)

        val udpConnect = decoded.records[2]
        assertEquals(2, udpConnect.sockType)

        val unixConnect = decoded.records[3]
        assertEquals(BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0, unixConnect.kind)
        assertEquals(BoundaryEventFile.FAMILY_UNIX, unixConnect.addrFamily)
        assertEquals("/tmp/test.sock", unixConnect.path1)

        val unixUnnamedBind = decoded.records[4]
        assertEquals(BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0, unixUnnamedBind.kind)
        assertEquals(BoundaryEventFile.FAMILY_UNIX, unixUnnamedBind.addrFamily)
        assertEquals(null, unixUnnamedBind.path1)
    }

    @Test
    fun `rejects bad magic, unknown kind, and non-NUL-terminated path`() {
        val badMagic = ByteArray(BoundaryEventFile.HEADER_SIZE)
        assertThrows(IllegalArgumentException::class.java) { BoundaryEventFile.decode(badMagic) }

        val badKind =
            buildFile(session = 1L, capacity = 4, reserved = 1L, entered = 1L, returned = 1L) {
                record(0) {
                    putInt(0, 3)
                    putLong(8, 1L)
                    putLong(48, 1L)
                    putInt(56, 99) // invalid kind
                    putInt(84, 1)
                }
            }
        assertThrows(IllegalArgumentException::class.java) { BoundaryEventFile.decode(badKind) }

        val badPath =
            buildFile(session = 1L, capacity = 4, reserved = 1L, entered = 1L, returned = 1L) {
                record(0) {
                    putInt(0, 3)
                    putLong(8, 1L)
                    putLong(48, 1L)
                    putInt(56, BoundaryEventFile.Kind.MKDIR0.wireCode)
                    putInt(84, 1)
                    putInt(88, 3)
                    put(112, byteArrayOf('a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte())) // no NUL
                }
            }
        assertThrows(IllegalArgumentException::class.java) { BoundaryEventFile.decode(badPath) }
    }

    @Test
    fun `counts unpublished zero slots without discarding valid records`() {
        val bytes =
            buildFile(session = 1L, capacity = 4, reserved = 2L, entered = 1L, returned = 1L) {
                record(1) {
                    putInt(0, 3)
                    putLong(8, 200L)
                    putLong(48, 1L)
                    putInt(56, BoundaryEventFile.Kind.RMDIR0.wireCode)
                    putInt(84, 1)
                    putPath(112, 88, "/tmp/dir")
                }
            }
        val decoded = BoundaryEventFile.decode(bytes)
        assertEquals(1, decoded.unpublishedSlots)
        assertEquals(1, decoded.records.size)
        assertEquals("/tmp/dir", decoded.records.single().path1)
    }

    private class RecordBuilder(
        private val bytes: ByteArray,
        private val base: Int,
    ) {
        private val buf = ByteBuffer.wrap(bytes, base, BoundaryEventFile.RECORD_SIZE).slice().order(ByteOrder.LITTLE_ENDIAN)

        fun putInt(
            offset: Int,
            value: Int,
        ) {
            buf.putInt(offset, value)
        }

        fun putLong(
            offset: Int,
            value: Long,
        ) {
            buf.putLong(offset, value)
        }

        fun put(
            offset: Int,
            data: ByteArray,
        ) {
            System.arraycopy(data, 0, bytes, base + offset, data.size)
        }

        fun putPath(
            pathOffset: Int,
            lenOffset: Int,
            value: String,
        ) {
            val utf8 = value.toByteArray(StandardCharsets.UTF_8)
            System.arraycopy(utf8, 0, bytes, base + pathOffset, utf8.size)
            bytes[base + pathOffset + utf8.size] = 0
            buf.putInt(lenOffset, utf8.size + 1)
        }
    }

    private class FileBuilder(
        val bytes: ByteArray,
    ) {
        fun record(
            index: Int,
            block: RecordBuilder.() -> Unit,
        ) {
            RecordBuilder(bytes, BoundaryEventFile.HEADER_SIZE + index * BoundaryEventFile.RECORD_SIZE).block()
        }
    }

    private fun buildFile(
        session: Long,
        capacity: Int,
        reserved: Long,
        entered: Long,
        returned: Long,
        block: FileBuilder.() -> Unit,
    ): ByteArray {
        val count = minOf(reserved, capacity.toLong()).toInt()
        val bytes = ByteArray(BoundaryEventFile.HEADER_SIZE + count * BoundaryEventFile.RECORD_SIZE)
        val header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        System.arraycopy("MZBE".toByteArray(StandardCharsets.US_ASCII), 0, bytes, 0, 4)
        header.putShort(4, BoundaryEventFile.VERSION.toShort())
        header.putShort(6, BoundaryEventFile.HEADER_SIZE.toShort())
        header.putInt(8, BoundaryEventFile.RECORD_SIZE)
        header.putInt(12, capacity)
        header.putLong(16, session)
        header.putLong(24, reserved)
        header.putLong(32, reserved)
        header.putLong(40, entered)
        header.putLong(48, returned)
        header.putLong(88, 1L)
        header.putLong(96, 100L)
        FileBuilder(bytes).block()
        return bytes
    }
}
