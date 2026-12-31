package dev.mazewall.profiler.jvmtiebpf.ringbuf
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import java.lang.foreign.Arena
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

class SyscallInvocationEventTest {
    @Test
    fun `decodes the fixed little endian syscall invocation wire record`() {
        val bytes = ByteArray(SyscallInvocationEvent.SIZE_BYTES)
        putLong(bytes, 0, 0x0102_0304_0506_0708L)
        putInt(bytes, 8, 17)
        putInt(bytes, 12, 23)
        putInt(bytes, 16, 257)
        putInt(bytes, 20, SyscallInvocationEvent.FLAG_VTHREAD_EXPERIMENTAL)
        putLong(bytes, 24, 101)
        putLong(bytes, 32, 202)
        (0 until SyscallInvocationEvent.ARGUMENT_COUNT).forEach { putLong(bytes, 40 + it * 8, it.toLong() + 1000) }

        assertEquals(
            SyscallInvocationEvent(
                ktimeNs = 0x0102_0304_0506_0708u,
                tgid = 17u,
                tid = 23u,
                syscallNr = 257,
                flags = SyscallInvocationEvent.FLAG_VTHREAD_EXPERIMENTAL,
                invocationId = 101u,
                sequence = 202u,
                args = List(SyscallInvocationEvent.ARGUMENT_COUNT) { it.toULong() + 1000u },
            ),
            SyscallInvocationEvent.fromBytes(bytes),
        )
    }

    @Test
    fun `rejects short and malformed argument records`() {
        assertFailsWith<IllegalArgumentException> { SyscallInvocationEvent.fromBytes(ByteArray(1)) }
        assertFailsWith<IllegalArgumentException> {
            SyscallInvocationEvent(
                ktimeNs = 0u,
                tgid = 0u,
                tid = 0u,
                syscallNr = 0,
                flags = 0,
                invocationId = 0u,
                sequence = 0u,
                args = emptyList(),
            )
        }
    }

    @Test
    fun `direct ring decoder argument construction controls preserve immutable event content`() {
        val bytes = ByteArray(SyscallInvocationEvent.SIZE_BYTES)
        putLong(bytes, 0, 101)
        putInt(bytes, 8, 17)
        putInt(bytes, 12, 23)
        putInt(bytes, 16, 257)
        putLong(bytes, 24, 101)
        putLong(bytes, 32, 202)
        (0 until SyscallInvocationEvent.ARGUMENT_COUNT).forEach { putLong(bytes, 40 + it * 8, it.toLong() + 1000) }

        Arena.ofConfined().use { arena ->
            val segment = arena.allocate(bytes.size.toLong())
            segment.asByteBuffer().put(bytes)
            val immutableFactory = SyscallInvocationEvent.fromSegment(segment)
            val lambdaCopy = SyscallInvocationEvent.fromSegment(segment, legacyArgumentListConstruction = true)

            assertEquals(immutableFactory, lambdaCopy)
            assertEquals(immutableFactory.args, lambdaCopy.args)
            assertContentEquals(longArrayOf(1000, 1001, 1002, 1003, 1004, 1005), immutableFactory.takeOwnedArguments())
            assertEquals(List(SyscallInvocationEvent.ARGUMENT_COUNT) { it.toULong() + 1000u }, immutableFactory.args)
            assertSame(immutableFactory.args, immutableFactory.args)
            assertFailsWith<IllegalStateException> { immutableFactory.takeOwnedArguments() }
        }
    }

    @Test
    fun `decodes extended 352 byte path two-path openat2 sockaddr and unknown operands`() {
        fun baseExt(
            syscallNr: Int,
            meta: Int,
            aux: Int = 0,
            arg3: Long = 0L,
        ): ByteArray =
            ByteArray(SyscallInvocationEvent.EXTENDED_SIZE_BYTES).also { bytes ->
                putLong(bytes, 0, 100L)
                putInt(bytes, 8, 10)
                putInt(bytes, 12, 20)
                putInt(bytes, 16, syscallNr)
                putLong(bytes, 24, 1L)
                putLong(bytes, 32, 2L)
                putLong(bytes, 40 + 3 * 8, arg3)
                putInt(bytes, SyscallInvocationEvent.OFF_OPERAND_META, meta)
                putInt(bytes, SyscallInvocationEvent.OFF_OPERAND_AUX, aux)
            }

        fun meta(
            kind: Int,
            flags: Int = 0,
            len: Int = 0,
        ): Int = kind or (flags shl 8) or (len shl 16)

        // Valid path
        val pathStr = "/etc/hosts\u0000".toByteArray(Charsets.UTF_8)
        val pathBytes = baseExt(257, meta(SyscallInvocationEvent.OPERAND_KIND_PATH, len = pathStr.size))
        pathStr.copyInto(pathBytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        val pathEv = SyscallInvocationEvent.fromBytes(pathBytes)
        assertEquals(CapturedOperand.Path("/etc/hosts", truncated = false, readFailed = false), pathEv.operand)
        Arena.ofConfined().use { arena ->
            val seg = arena.allocate(pathBytes.size.toLong())
            seg.asByteBuffer().put(pathBytes)
            assertEquals(pathEv, SyscallInvocationEvent.fromSegment(seg))
        }

        // Truncated & read-failed & invalid UTF-8 paths
        val truncBytes = baseExt(257, meta(SyscallInvocationEvent.OPERAND_KIND_PATH, SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED, pathStr.size))
        pathStr.copyInto(truncBytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        assertEquals(
            CapturedOperand.Path("/etc/hosts", truncated = true, readFailed = false),
            SyscallInvocationEvent.fromBytes(truncBytes).operand,
        )
        val failBytes = baseExt(257, meta(SyscallInvocationEvent.OPERAND_KIND_PATH, SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED, 0))
        assertEquals(
            CapturedOperand.Path(null, truncated = false, readFailed = true),
            SyscallInvocationEvent.fromBytes(failBytes).operand,
        )
        val badUtf8 = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00)
        val badUtf8Bytes = baseExt(257, meta(SyscallInvocationEvent.OPERAND_KIND_PATH, len = badUtf8.size))
        badUtf8.copyInto(badUtf8Bytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        assertEquals(
            CapturedOperand.Path(null, truncated = false, readFailed = true),
            SyscallInvocationEvent.fromBytes(badUtf8Bytes).operand,
        )

        // TwoPaths (both valid + partial failure)
        val p1 = "/a/old\u0000".toByteArray(Charsets.UTF_8)
        val p2 = "/b/new\u0000".toByteArray(Charsets.UTF_8)
        val twoBytes = baseExt(264, meta(SyscallInvocationEvent.OPERAND_KIND_TWO_PATHS, len = p1.size), aux = p2.size)
        p1.copyInto(twoBytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        p2.copyInto(twoBytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD + SyscallInvocationEvent.TWO_PATH_SLOT_BYTES)
        assertEquals(
            CapturedOperand.TwoPaths(
                CapturedOperand.Path("/a/old", false, false),
                CapturedOperand.Path("/b/new", false, false),
            ),
            SyscallInvocationEvent.fromBytes(twoBytes).operand,
        )
        val twoPartial =
            baseExt(
                264,
                meta(SyscallInvocationEvent.OPERAND_KIND_TWO_PATHS, SyscallInvocationEvent.OPERAND_FLAG_AUX_READ_FAILED, p1.size),
                aux = 0,
            )
        p1.copyInto(twoPartial, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        assertEquals(
            CapturedOperand.TwoPaths(
                CapturedOperand.Path("/a/old", false, false),
                CapturedOperand.Path(null, false, true),
            ),
            SyscallInvocationEvent.fromBytes(twoPartial).operand,
        )

        // OpenAt2 valid and failed open_how
        val howBytes = baseExt(437, meta(SyscallInvocationEvent.OPERAND_KIND_OPENAT2, len = pathStr.size), arg3 = 24L)
        putLong(howBytes, 96, 1L) // flags = O_WRONLY
        putLong(howBytes, 104, 0x1A4L) // mode = 0644
        putLong(howBytes, 112, 0x04L) // resolve
        pathStr.copyInto(howBytes, SyscallInvocationEvent.OPENAT2_PATH_OFFSET)
        assertEquals(
            CapturedOperand.OpenAt2("/etc/hosts", false, false, 1L, 0x1A4L, 0x04L, 24L, false),
            SyscallInvocationEvent.fromBytes(howBytes).operand,
        )
        val howFail =
            baseExt(
                437,
                meta(SyscallInvocationEvent.OPERAND_KIND_OPENAT2, SyscallInvocationEvent.OPERAND_FLAG_AUX_READ_FAILED, pathStr.size),
                arg3 = 8L,
            )
        pathStr.copyInto(howFail, SyscallInvocationEvent.OPENAT2_PATH_OFFSET)
        assertEquals(
            CapturedOperand.OpenAt2("/etc/hosts", false, false, null, null, null, 8L, true),
            SyscallInvocationEvent.fromBytes(howFail).operand,
        )

        // SockAddr valid, truncated, read-failed
        val addr = byteArrayOf(2, 0, 0x1F, 0x90.toByte(), 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        val sockBytes = baseExt(42, meta(SyscallInvocationEvent.OPERAND_KIND_SOCKADDR, len = addr.size), aux = addr.size)
        addr.copyInto(sockBytes, SyscallInvocationEvent.OFF_OPERAND_PAYLOAD)
        val sockOp = SyscallInvocationEvent.fromBytes(sockBytes).operand as CapturedOperand.SockAddr
        assertContentEquals(addr, sockOp.bytes)
        assertEquals(16, sockOp.originalLength)
        assertEquals(false, sockOp.truncated)
        assertEquals(false, sockOp.readFailed)

        val sockFail = baseExt(42, meta(SyscallInvocationEvent.OPERAND_KIND_SOCKADDR, SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED, 0), aux = 16)
        assertEquals(true, (SyscallInvocationEvent.fromBytes(sockFail).operand as CapturedOperand.SockAddr).readFailed)

        val sockTrunc = baseExt(42, meta(SyscallInvocationEvent.OPERAND_KIND_SOCKADDR, SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED, 128), aux = 200)
        assertEquals(true, (SyscallInvocationEvent.fromBytes(sockTrunc).operand as CapturedOperand.SockAddr).truncated)

        // Unknown kind & invalid exact sizes
        val unknown = baseExt(999, meta(99, flags = 0x05, len = 0))
        assertEquals(CapturedOperand.Unknown(99, 0x05), SyscallInvocationEvent.fromBytes(unknown).operand)
        assertFailsWith<IllegalArgumentException> { SyscallInvocationEvent.fromBytes(ByteArray(120)) }
        assertFailsWith<IllegalArgumentException> { SyscallInvocationEvent.fromBytes(ByteArray(400)) }
    }

    private fun putInt(
        bytes: ByteArray,
        offset: Int,
        value: Int,
    ) {
        repeat(Int.SIZE_BYTES) { index -> bytes[offset + index] = (value ushr (index * 8)).toByte() }
    }

    private fun putLong(
        bytes: ByteArray,
        offset: Int,
        value: Long,
    ) {
        repeat(Long.SIZE_BYTES) { index -> bytes[offset + index] = (value ushr (index * 8)).toByte() }
    }
}
