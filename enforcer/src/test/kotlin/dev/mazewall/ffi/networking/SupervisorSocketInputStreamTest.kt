package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.enforcer.networking.SupervisorSocketInputStream
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.InterruptedIOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class SupervisorSocketInputStreamTest {
    @Test
    fun `close does not close the externally managed socket`() {
        val closeCount = AtomicInteger(0)
        LinuxNative.setEngine(
            MockNativeEngine(
                fileSystem = object : MockNativeFileSystem() {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) =
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(closeCount.incrementAndGet().toLong())
                },
            ),
        )
        try {
            dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                SupervisorSocketInputStream(
                    TestFileDescriptors
                    .replace<FileDescriptorRole.UnixSocket>(99),
                        arena,
                ).close()
            }
            assertEquals(0, closeCount.get())
        } finally {
            LinuxNative.resetToDefault()
        }
    }

    @Test
    fun `read loop aborts immediately when thread is interrupted`() {
        dev.mazewall.ffi.memory.NativeArena.ofShared().use { arena ->
            // Given an open socket pair so read() blocks waiting for data
            val sv = arena.allocate(8L)
            val res = LinuxNative.networking.socketpair(1, 1, 0, sv) // AF_UNIX=1, SOCK_STREAM=1
            if (res is LinuxNative.SyscallResult.Error) {
                throw AssertionError("socketpair failed: \${res.errno}")
            }

            val readFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(sv.readInt(0L))
            val writeFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(sv.readInt(4L))

            val inputStream = SupervisorSocketInputStream(readFd, arena)

            val exceptionRef = AtomicReference<Throwable>()
            val readThread = Thread {
                try {
                    Thread.currentThread().interrupt()
                    inputStream.read()
                } catch (e: Throwable) {
                    exceptionRef.set(e)
                }
            }

            readThread.start()

            // Then it should terminate quickly
            readThread.join(5000)
            assertFalse(readThread.isAlive, "Thread did not terminate after interrupt")

            val exception = exceptionRef.get()
            assertNotNull(exception, "Expected an exception to be thrown")
            assertTrue(exception is InterruptedIOException, "Expected InterruptedIOException, got ${exception?.javaClass}")
            assertTrue(exception?.message?.contains("Thread [") == true)
            assertTrue(exception?.message?.contains("supervisor socket read") == true)

            LinuxNative.fileSystem.close(readFd)
            LinuxNative.fileSystem.close(writeFd)
        }
    }

    @Test
    fun `read array loop aborts immediately when thread is interrupted`() {
        dev.mazewall.ffi.memory.NativeArena.ofShared().use { arena ->
            // Given an open socket pair so read() blocks waiting for data
            val sv = arena.allocate(8L)
            val res = LinuxNative.networking.socketpair(1, 1, 0, sv) // AF_UNIX=1, SOCK_STREAM=1
            if (res is LinuxNative.SyscallResult.Error) {
                throw AssertionError("socketpair failed: \${res.errno}")
            }

            val readFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(sv.readInt(0L))
            val writeFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(sv.readInt(4L))

            val inputStream = SupervisorSocketInputStream(readFd, arena)

            val exceptionRef = AtomicReference<Throwable>()
            val readThread = Thread {
                try {
                    Thread.currentThread().interrupt()
                    val buf = ByteArray(10)
                    inputStream.read(buf, 0, 10)
                } catch (e: Throwable) {
                    exceptionRef.set(e)
                }
            }

            readThread.start()

            // Then it should terminate quickly
            readThread.join(5000)
            assertFalse(readThread.isAlive, "Thread did not terminate after interrupt")

            val exception = exceptionRef.get()
            assertNotNull(exception, "Expected an exception to be thrown")
            assertTrue(exception is InterruptedIOException, "Expected InterruptedIOException, got ${exception?.javaClass}")
            assertTrue(exception?.message?.contains("Thread [") == true)
            assertTrue(exception?.message?.contains("supervisor socket bulk read") == true)

            LinuxNative.fileSystem.close(readFd)
            LinuxNative.fileSystem.close(writeFd)
        }
    }
}
