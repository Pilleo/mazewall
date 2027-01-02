package dev.mazewall.platform.seccomp

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.testing.withNativeEngine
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
    fun `checkNotificationValidity classifies Valid Gone Interrupted and Failed reusing scratch buffer`() {
        val engine = MockNativeEngine()
        val fd = FileDescriptor.seccompNotif(11)
        val queue = ArrayDeque<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>()
        engine.onIoctl = { _, req, _ ->
            assertEquals(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID, req)
            queue.removeFirst()
        }
        NativeArena.ofConfined().use { arena ->
            val scratch = arena.allocate(Long.SIZE_BYTES.toLong(), Long.SIZE_BYTES.toLong())

            queue.addLast(LinuxNative.SyscallResult.Success(0L))
            assertEquals(NotifValidity.Valid, UserNotifValidation.checkNotificationValidity(engine.raw, fd, 1L, scratch))

            queue.addLast(LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L))
            assertEquals(NotifValidity.Gone, UserNotifValidation.checkNotificationValidity(engine.raw, fd, 2L, scratch))

            queue.addLast(LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L))
            assertEquals(NotifValidity.Failed(NativeConstants.EINVAL), UserNotifValidation.checkNotificationValidity(engine.raw, fd, 3L, scratch))

            repeat(3) { queue.addLast(LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)) }
            assertEquals(NotifValidity.Interrupted, UserNotifValidation.checkNotificationValidity(engine.raw, fd, 4L, scratch, maxAttempts = 3))

            val tooSmall = arena.allocate(4L, 4L)
            assertThrows(IllegalArgumentException::class.java) {
                UserNotifValidation.checkNotificationValidity(engine.raw, fd, 5L, tooSmall)
            }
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
            assertThrows(dev.mazewall.platform.engine.NativeSyscallException::class.java) {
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

    @Test
    fun `withValidatedRead enforces PreRead and PostRead gates`() {
        val engine = MockNativeEngine()
        val fd = FileDescriptor.seccompNotif(12)
        val responses = ArrayDeque<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>()
        engine.onIoctl = { _, req, arg ->
            assertEquals(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID, req)
            assertEquals(77L, arg.readLong(0L))
            responses.removeFirst()
        }

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                // Case 1: PreRead invalid -> neither read nor commit executes.
                responses.addLast(LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L))
                var readCalled = false
                var commitCalled = false
                val r1 = UserNotifValidation.withValidatedRead(
                    engine.raw,
                    fd,
                    77L,
                    onInvalid = { "invalid" },
                    read = {
                        readCalled = true
                        "data"
                    },
                    commit = { _, _ ->
                        commitCalled = true
                        "committed"
                    },
                )
                assertEquals("invalid", r1)
                assertFalse(readCalled)
                assertFalse(commitCalled)

                // Case 2: PreRead valid, PostRead invalid -> read executes, commit skipped.
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                responses.addLast(LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L))
                val r2 = UserNotifValidation.withValidatedRead(
                    engine.raw,
                    fd,
                    77L,
                    onInvalid = { "stale" },
                    read = { pre ->
                        assertEquals(77L, pre.notificationId)
                        readCalled = true
                        "data"
                    },
                    commit = { _, _ ->
                        commitCalled = true
                        "committed"
                    },
                )
                assertEquals("stale", r2)
                assertTrue(readCalled)
                assertFalse(commitCalled)

                // Case 3: Both valid -> commit receives PostRead proof with matching id.
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                val r3 = UserNotifValidation.withValidatedRead(
                    engine.raw,
                    fd,
                    77L,
                    onInvalid = { "invalid" },
                    read = { "payload" },
                    commit = { value, post ->
                        assertEquals(77L, post.notificationId)
                        commitCalled = true
                        "$value:${post.notificationId}"
                    },
                )
                assertEquals("payload:77", r3)
                assertTrue(commitCalled)

                // Case 4: revalidate carries proof lineage.
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                val pre = checkNotNull(UserNotifValidation.validatePreRead(engine.raw, fd, 77L))
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                val post = checkNotNull(UserNotifValidation.validatePostRead(engine.raw, fd, pre))
                responses.addLast(LinuxNative.SyscallResult.Success(0L))
                val re = checkNotNull(UserNotifValidation.revalidate(engine.raw, fd, post))
                assertEquals(77L, re.notificationId)
            }
        }
    }
}
