package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.writeByte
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
import dev.mazewall.platform.seccomp.daemon.LoopAction
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import dev.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class SeccompSessionHandlerTest {
    @Test
    fun `control socket read retries EINTR without terminating the session`() {
        var readCalls = 0
        val memory = object : MockNativeMemory() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                readCalls++
                if (readCalls == 1) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                }
                buf.writeByte(0L, 0x01)
                return LinuxNative.SyscallResult.Success(1L)
            }
        }
        val engine = MockNativeEngine(memory = memory)
        val notifHandler = object : SeccompNotifHandler {
            context(arena: NativeArena)
            override fun beginNotification(
                notif: ManagedSegment,
                resp: ManagedSegment,
                listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                deadline: dev.mazewall.platform.lifecycle.Deadline,
            ): dev.mazewall.platform.seccomp.daemon.NotificationWork = error("unused")
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors
                .replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = notifHandler,
            engine = engine,
        )

        handler.retireAfter {
            NativeArena.ofConfined().use { arena ->
                val pollFds = arena.allocate(Layouts.POLLFD, 2)
                val socketPollFd = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
                socketPollFd.setFd(10)
                socketPollFd.setRevents(NativeConstants.POLLIN)

                val action = with(arena) { handler.handleActiveListener(pollFds) }

                assertEquals(LoopAction.Continue, action)
                assertEquals(2, readCalls)
                assertFalse(handler.isTerminated)
            }
        }
    }
}
