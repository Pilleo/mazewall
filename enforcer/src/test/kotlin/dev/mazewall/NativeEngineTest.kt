package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.typed
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.GuardProcessDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource

@GuardProcessDescriptors
class NativeEngineTest {
    internal class IoctlCase<P : IoctlPayload>(
        val command: IoctlCommand<P>,
        val payload: dev.mazewall.ffi.TypedSegment<P>,
    ) {
        fun invoke(fd: FileDescriptor<*, FdState.Open, FdOwnership>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.raw.ioctl(fd, command, payload)
    }

    companion object {
        @JvmStatic
        @JvmName("ioctlCommands")
        internal fun ioctlCommands() =
            listOf(
                IoctlCase(
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV,
                    dev.mazewall.ffi.memory.ManagedSegment.NULL
                        .typed(),
                ),
                IoctlCase(
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND,
                    dev.mazewall.ffi.memory.ManagedSegment.NULL
                        .typed(),
                ),
                IoctlCase(
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD,
                    dev.mazewall.ffi.memory.ManagedSegment.NULL
                        .typed(),
                ),
            )
    }

    @AfterEach
    fun tearDown() {
        // Always reset to real engine after each test to avoid polluting other tests
        LinuxNative.resetToDefault()
    }

    @ParameterizedTest
    @MethodSource("ioctlCommands")
    internal fun `strongly typed ioctl signature delegates correctly and integrates with MockNativeEngine`(case: IoctlCase<*>) {
        val mock = MockNativeEngine()
        var lastCommandCode = -1L
        mock.onIoctl = { _, request, _ ->
            lastCommandCode = request
            LinuxNative.SyscallResult.Success(99L)
        }

        LinuxNative.setEngine(mock)

        val dummyFd = FileDescriptor.generic(100)
        val result = case.invoke(dummyFd)
        assertEquals(99L, result.getOrThrow("test"))
        assertEquals(case.command.code, lastCommandCode)
    }

    @Test
    fun `LinuxNative delegates to injected engine`() {
        val mock = MockNativeEngine()
        mock.process.prctlResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42)

        LinuxNative.setEngine(mock)

        val result = LinuxNative.process.prctl(
            dev.mazewall.platform.syscall.PrctlCommand
            .SetNoNewPrivs(true),
        )
        assertEquals(42L, result.getOrThrow("test"))
    }

    @Test
    fun `fault injection works for errno`() {
        val mock = MockNativeEngine()
        mock.syscallResult = LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(13, -1) // EACCES

        LinuxNative.setEngine(mock)

        val result = LinuxNative.raw.syscall(1L)
        assertEquals(13, (result as LinuxNative.SyscallResult.Error).errno)
    }

    @Test
    fun `contracts allow local val initialization inside nativeScope`() {
        val initializedInScope: String
        dev.mazewall.ffi.memory.nativeScope {
            initializedInScope = "hello"
        }
        assertEquals("hello", initializedInScope)
    }

    @Test
    fun `SyscallResult isSuccess and isFailure smart casts correctly`() {
        val successResult: LinuxNative.SyscallResult<String, LinuxNative.SyscallHandledState.Unhandled> =
            LinuxNative.SyscallResult.Success("test-value")

        if (successResult.isSuccess()) {
            // Smart cast allows accessing .value directly on successResult
            assertEquals("test-value", successResult.value)
        } else {
            org.junit.jupiter.api.Assertions
                .fail("Expected success")
        }

        val failureResult: LinuxNative.SyscallResult<String, LinuxNative.SyscallHandledState.Unhandled> =
            LinuxNative.SyscallResult.Error(5, -1L)

        if (failureResult.isFailure()) {
            // Smart cast allows accessing .errno directly on failureResult
            assertEquals(5, failureResult.errno)
        } else {
            org.junit.jupiter.api.Assertions
                .fail("Expected failure")
        }
    }

    @Test
    fun `poll delegates to engine with a borrowed descriptor`() {
        val mock = MockNativeEngine()
        var polled = false
        mock.onPoll = { _: dev.mazewall.ffi.memory.ManagedSegment, _: Long, _: Int ->
            polled = true
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1L)
        }
        LinuxNative.setEngine(mock)
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val pollfd = arena.allocate(dev.mazewall.ffi.Layouts.POLLFD_SIZE)
            pollfd.writeInt(dev.mazewall.ffi.Layouts.POLLFD_FD_OFFSET, 97)
            val result = LinuxNative.raw.poll(pollfd, 1L, 0)
            assertEquals(1L, result.getOrThrow("poll"))
            assertTrue(polled)
        }
    }
}
