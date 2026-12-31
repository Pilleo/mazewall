package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.portal.Capability
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.stream.Stream
import java.util.zip.Adler32
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalBuiltinDispatchTest {
    @ParameterizedTest(name = "echo returns payload verbatim ({0})")
    @MethodSource("echoPayloads")
    fun `echo returns payload verbatim`(
        label: String,
        payload: ByteArray,
    ) {
        val result = PortalBuiltinDispatch.handle(PortalMethod.Echo, payload, emptyList())
        assertContentEquals(payload, result, "echo mismatch for $label")
    }

    @ParameterizedTest(name = "sleep clamps non-positive duration ({0})")
    @MethodSource("nonPositiveSleepPayloads")
    fun `sleep clamps zero and negative durations without blocking`(
        label: String,
        payload: ByteArray,
    ) {
        val result = PortalBuiltinDispatch.handle(PortalMethod.Sleep, payload, emptyList())
        assertContentEquals(ByteArray(0), result, "sleep mismatch for $label")
    }

    @Test
    fun `generated method throws UnknownPortalMethod`() {
        val method = PortalMethod.Generated(42)
        val failure = assertFailsWith<UnknownPortalMethod> {
            PortalBuiltinDispatch.handle(method, ByteArray(0), emptyList())
        }
        assertEquals(method, failure.method)
    }

    @Test
    fun `checksum retries on EINTR and returns big-endian Adler32`() {
        val first = "hello ".toByteArray(Charsets.UTF_8)
        val second = "world".toByteArray(Charsets.UTF_8)
        val expected = Adler32().apply {
            update(first)
            update(second)
        }
        val expectedBytes =
            ByteBuffer
                .allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(expected.value.toInt())
                .array()

        val responses = ArrayDeque<((ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)>(
            listOf(
                { buf ->
                    ManagedSegment.copy(first, 0, buf, 0L, first.size)
                    LinuxNative.SyscallResult.Success(first.size.toLong())
                },
                { LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L) },
                { buf ->
                    ManagedSegment.copy(second, 0, buf, 0L, second.size)
                    LinuxNative.SyscallResult.Success(second.size.toLong())
                },
                { LinuxNative.SyscallResult.Success(0L) },
            ),
        )
        val result = withReadEngine(responses) { cap ->
            PortalBuiltinDispatch.handle(PortalMethod.Checksum, ByteArray(0), listOf(cap))
        }
        assertContentEquals(expectedBytes, result)
    }

    @Test
    fun `checksum of empty stream returns Adler32 initial value`() {
        val expectedBytes =
            ByteBuffer
                .allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(1)
                .array()
        val responses = ArrayDeque<((ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)>(
            listOf { LinuxNative.SyscallResult.Success(0L) },
        )
        val result = withReadEngine(responses) { cap ->
            PortalBuiltinDispatch.handle(PortalMethod.Checksum, ByteArray(0), listOf(cap))
        }
        assertContentEquals(expectedBytes, result)
    }

    @Test
    fun `checksum fails closed on non-EINTR read error`() {
        val responses = ArrayDeque<((ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)>(
            listOf { LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L) },
        )
        val failure = assertFailsWith<IllegalStateException> {
            withReadEngine(responses) { cap ->
                PortalBuiltinDispatch.handle(PortalMethod.Checksum, ByteArray(0), listOf(cap))
            }
        }
        assertTrue(failure.message.orEmpty().contains("checksum read errno=${NativeConstants.EIO}"))
    }

    @Test
    fun `checksum rejects missing or multiple capabilities`() {
        assertFailsWith<NoSuchElementException> {
            PortalBuiltinDispatch.handle(PortalMethod.Checksum, ByteArray(0), emptyList())
        }
        val first = Capability.readFd(TestFileDescriptors.adopt(73101, FileDescriptorRole.Granted))
        val second = Capability.readFd(TestFileDescriptors.adopt(73102, FileDescriptorRole.Granted))
        assertFailsWith<IllegalArgumentException> {
            PortalBuiltinDispatch.handle(PortalMethod.Checksum, ByteArray(0), listOf(first, second))
        }
    }

    private fun withReadEngine(
        responses: ArrayDeque<(ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>,
        block: (Capability.ReadFd) -> ByteArray,
    ): ByteArray {
        val snapshot = LinuxNative.snapshot()
        val cap = Capability.readFd(TestFileDescriptors.adopt(73100, FileDescriptorRole.Granted))
        LinuxNative.setEngine(
            object : NativeEngine by snapshot {
                override val memory =
                    object : NativeMemory by snapshot.memory {
                        override fun read(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            buf: ManagedSegment,
                            count: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = responses.removeFirst()(buf)
                    }
            },
        )
        return try {
            block(cap)
        } finally {
            LinuxNative.setEngine(snapshot)
        }
    }

    private companion object {
        @JvmStatic
        fun echoPayloads(): Stream<Arguments> =
            Stream.of(
                Arguments.of("empty", ByteArray(0)),
                Arguments.of("single-byte", byteArrayOf(0x7F)),
                Arguments.of("binary", byteArrayOf(0, 1, 2, 127, -128, -1)),
            )

        @JvmStatic
        fun nonPositiveSleepPayloads(): Stream<Arguments> =
            Stream.of(
                Arguments.of("zero", byteArrayOf(0, 0, 0, 0)),
                Arguments.of("negative-one", byteArrayOf(-1, -1, -1, -1)),
            )
    }
}
