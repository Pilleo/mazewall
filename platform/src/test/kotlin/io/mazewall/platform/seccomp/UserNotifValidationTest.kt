@file:Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")

package io.mazewall.platform.seccomp

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeDescriptorReceipt
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.testing.withNativeEngine
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class UserNotifValidationTest {
    @Test
    fun `isNotificationValid retries EINTR and reports EOENT as false`() {
        val engine = MockNativeEngine()
        val fd = FileDescriptor.seccompNotif(11)
        var calls = 0
        var seenId = -1L
        engine.onIoctl = { _, req, arg ->
            assertEquals(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID, req)
            seenId = arg.readLong(0L)
            calls++
            when (calls) {
                1 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                2 -> LinuxNative.SyscallResult.Success(0L)
                else -> LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            }
        }

        NativeArena.ofConfined().use { arena ->
            assertTrue(UserNotifValidation.isNotificationValid(engine.raw, fd, 99L, arena))
            assertEquals(99L, seenId)
            assertEquals(2, calls)
            assertFalse(UserNotifValidation.isNotificationValid(engine.raw, fd, 100L, arena))
            assertEquals(100L, seenId)
        }
    }

    @Test
    fun `installUserNotifFilter normalizes low fd above stdio sets cloexec and nonblock and closes on rollback`() {
        var fcntlHandler: (
            FileDescriptor<*, FdState.Open, FdOwnership>,
            Int,
            Long,
        ) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ ->
            LinuxNative.SyscallResult.Success(0L)
        }
        val engine =
            object : MockNativeEngine() {
                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val res = fcntlHandler(fd, cmd, arg)
                    return if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) {
                        res.testAcquisition()
                    } else {
                        res
                    }
                }
            }
        var syscallAttempts = 0
        val closedFds = mutableListOf<Int>()
        val fcntlCalls = mutableListOf<Pair<Int, Int>>()

        engine.onSyscall = { _, a1, a2, _, _, _, _ ->
            assertEquals(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong(), (a1 as NativeArg.LongArg).value)
            assertEquals(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER, (a2 as NativeArg.LongArg).value)
            syscallAttempts++
            if (syscallAttempts == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(
                    2L,
                    listOf(NativeDescriptorReceipt.acquired(2)),
                )
            }
        }
        fcntlHandler = { fd, cmd, arg ->
            fcntlCalls += fd.value to cmd
            when (cmd) {
                NativeConstants.F_DUPFD_CLOEXEC -> {
                    assertEquals(3L, arg)
                    LinuxNative.SyscallResult.Success(
                        17L,
                        listOf(NativeDescriptorReceipt.acquired(17)),
                    )
                }
                NativeConstants.F_GETFL -> LinuxNative.SyscallResult.Success(0L)
                NativeConstants.F_SETFL -> {
                    assertEquals(NativeConstants.O_NONBLOCK, arg)
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.fileSystem.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }

        NativeArena.ofConfined().use { arena ->
            val dummyFprog = arena.allocate(16L, 8L)
            val listener = UserNotifValidation.installUserNotifFilter(engine, Arch.AMD64, dummyFprog)
            assertEquals(17, listener.value)
            assertEquals(2, syscallAttempts)
            assertEquals(listOf(2), closedFds)
            assertTrue(fcntlCalls.contains(2 to NativeConstants.F_DUPFD_CLOEXEC))
            assertTrue(fcntlCalls.contains(17 to NativeConstants.F_SETFL))
        }
    }

    @Test
    fun `installUserNotifFilter rolls back and closes listener when setting O_NONBLOCK fails`() {
        var fcntlHandler: (
            FileDescriptor<*, FdState.Open, FdOwnership>,
            Int,
            Long,
        ) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ ->
            LinuxNative.SyscallResult.Success(0L)
        }
        val engine =
            object : MockNativeEngine() {
                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = fcntlHandler(fd, cmd, arg)
            }
        val closedFds = mutableListOf<Int>()
        engine.onSyscall = { _, _, _, _, _, _, _ ->
            LinuxNative.SyscallResult.Success(
                14L,
                listOf(NativeDescriptorReceipt.acquired(14)),
            )
        }
        fcntlHandler = { _, cmd, _ ->
            when (cmd) {
                NativeConstants.F_SETFD -> LinuxNative.SyscallResult.Success(0L)
                NativeConstants.F_GETFL -> LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.fileSystem.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }

        NativeArena.ofConfined().use { arena ->
            val dummyFprog = arena.allocate(16L, 8L)
            assertThrows(IllegalStateException::class.java) {
                UserNotifValidation.installUserNotifFilter(engine, Arch.AMD64, dummyFprog)
            }
        }
        assertEquals(listOf(14), closedFds)
    }

    @Test
    fun `LinuxNative subprocess delegates to active engine`() {
        val engine = MockNativeEngine()
        withNativeEngine(engine) {
            assertSame(engine.subprocess, LinuxNative.subprocess)
        }
    }
}
