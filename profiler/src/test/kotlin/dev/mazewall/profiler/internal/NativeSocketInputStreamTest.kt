package dev.mazewall.profiler.internal

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.params.ParameterizedClass
import org.junit.jupiter.params.provider.EnumSource
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.TimeUnit

class NativeSocketInputStreamTest {
    enum class ReadMode {
        SINGLE_BYTE,
        BULK,
        ;

        internal fun readByteOrEof(stream: NativeSocketInputStream): Int =
            when (this) {
                SINGLE_BYTE -> stream.read()
                BULK -> {
                    val buffer = ByteArray(1)
                    val read = stream.read(buffer)
                    if (read == -1) -1 else buffer[0].toInt() and 0xFF
                }
            }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `bulk read with length 0 should return 0`() {
        NativeArena.ofConfined().use { arena ->
            val stream = NativeSocketInputStream(
                TestFileDescriptors.replace<FileDescriptorRole.Generic>(1),
                arena,
                MockNativeMemory(),
            )
            val buffer = ByteArray(5)
            assertEquals(0, stream.read(buffer, 0, 0))
        }
    }

    @Nested
    @ParameterizedClass(name = "{0}")
    @EnumSource(ReadMode::class)
    inner class ReadModeBehavior(
        private val mode: ReadMode,
    ) {
        private fun withStream(
            onRead: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
            block: (NativeSocketInputStream) -> Unit,
        ) {
            val mock = MockNativeEngine(
                memory = object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = onRead(buf)
                },
            )
            NativeArena.ofConfined().use { arena ->
                val stream = NativeSocketInputStream(
                    TestFileDescriptors.replace<FileDescriptorRole.Generic>(1),
                    arena,
                    mock.memory,
                )
                block(stream)
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `retries on EINTR and returns payload`() {
            var attempts = 0
            withStream({ buf ->
                attempts++
                if (attempts <= 2) {
                    LinuxNative.SyscallResult.Error(4, -1L)
                } else {
                    ManagedSegment.copy(byteArrayOf(0x42.toByte()), 0, buf, 0L, 1)
                    LinuxNative.SyscallResult.Success(1L)
                }
            }) { stream ->
                assertEquals(0x42, mode.readByteOrEof(stream))
                assertEquals(3, attempts)
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `throws InterruptedIOException and preserves interrupt status when interrupted`() {
            withStream({ LinuxNative.SyscallResult.Error(4, -1L) }) { stream ->
                Thread.currentThread().interrupt()
                try {
                    val failure = assertThrows(InterruptedIOException::class.java) { mode.readByteOrEof(stream) }
                    assertTrue(Thread.currentThread().isInterrupted, "Interrupted status should be restored/preserved")
                    assertTrue(failure.message.orEmpty().contains("Thread [${Thread.currentThread().name}]"))
                } finally {
                    Thread.interrupted()
                }
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `triggers backoff on consecutive EINTRs and throws InterruptedIOException on sleep interrupt`() {
            var callCount = 0
            withStream({
                callCount++
                if (callCount == 4) Thread.currentThread().interrupt()
                LinuxNative.SyscallResult.Error(4, -1L)
            }) { stream ->
                try {
                    assertThrows(InterruptedIOException::class.java) { mode.readByteOrEof(stream) }
                    assertTrue(Thread.currentThread().isInterrupted, "Interrupted status should be restored/preserved")
                } finally {
                    Thread.interrupted()
                }
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `returns -1 on EOF`() {
            withStream({ LinuxNative.SyscallResult.Success(0L) }) { stream ->
                assertEquals(-1, mode.readByteOrEof(stream))
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `reports non-EINTR error instead of treating it as EOF`() {
            withStream({ LinuxNative.SyscallResult.Error(22, -1L) }) { stream ->
                val failure = assertThrows(IOException::class.java) { mode.readByteOrEof(stream) }
                assertTrue(failure.message.orEmpty().contains("errno=22 (EINVAL)"))
            }
        }

        @Test
        @Timeout(value = 5, unit = TimeUnit.SECONDS)
        fun `triggers progressive backoff on consecutive EINTRs and completes`() {
            var callCount = 0
            withStream({ buf ->
                callCount++
                if (callCount <= 5) {
                    LinuxNative.SyscallResult.Error(4, -1L)
                } else {
                    ManagedSegment.copy(byteArrayOf(0x42.toByte()), 0, buf, 0L, 1)
                    LinuxNative.SyscallResult.Success(1L)
                }
            }) { stream ->
                assertEquals(0x42, mode.readByteOrEof(stream))
                assertEquals(6, callCount)
            }
        }
    }
}
