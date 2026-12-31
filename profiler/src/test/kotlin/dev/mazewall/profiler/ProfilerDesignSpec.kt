package dev.mazewall.profiler.api

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SegmentPool
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.profiler.ffi.NativeIoOperations
import dev.mazewall.profiler.ffi.ProfilerTransport
import dev.mazewall.profiler.ffi.SocketLifecycleManager
import dev.mazewall.profiler.internal.engine.ProfilerMemoryReader
import dev.mazewall.profiler.internal.engine.ProfilerSessionHandler
import dev.mazewall.profiler.internal.engine.RecordingPreparation
import dev.mazewall.profiler.internal.engine.directProfilerPreparation
import dev.mazewall.profiler.internal.engine.driveNotification
import dev.mazewall.profiler.internal.engine.fillNotification
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import kotlin.test.assertEquals

class ProfilerDesignSpec {
    private class MockMemoryReader : ProfilerMemoryReader {
            var readStringResult: String? = null
            var resolveLinkResult: String? = null

            context(arena: dev.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? = readStringResult

            context(arena: dev.mazewall.ffi.memory.NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = if (link == "cwd") resolveLinkResult else null
        }

    private class MockTransport :
            ProfilerTransport,
            NativeIoOperations,
            SocketLifecycleManager {
            val ioctlCalls = mutableListOf<Long>()
            var nextNotifId = 123L
            var nextNotifPid = 456
            var nextNotifNr = 2
            val nextNotifArgs = LongArray(6)
            var nextPollResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L)

            override val raw = object : dev.mazewall.platform.engine.RawSyscallOperations {
                override fun poll(
                    fds: ManagedSegment,
                    nfds: Long,
                    timeout: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (nextPollResult is LinuxNative.SyscallResult.Success && (nextPollResult as LinuxNative.SyscallResult.Success).value > 0) {
                        val fdsSeg = MemorySegment.ofAddress(fds.address()).reinterpret(fds.byteSize())
                        val requested = fdsSeg.get(ValueLayout.JAVA_SHORT, 4L).toInt()
                        val ready = if ((requested and NativeConstants.POLLOUT.toInt()) != 0) {
                            NativeConstants.POLLOUT
                        } else {
                            NativeConstants.POLLIN
                        }
                        fdsSeg.set(ValueLayout.JAVA_SHORT, 6L, ready)
                    }
                    return nextPollResult
                }

                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                override fun syscall4(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                override fun ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    request: Long,
                    arg: ManagedSegment,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    ioctlCalls.add(request)
                    if (request == 0xc0502100L) { // RECV
                        val argSeg = MemorySegment.ofAddress(arg.address()).reinterpret(arg.byteSize())
                        argSeg.set(ValueLayout.JAVA_LONG, 0L, nextNotifId) // id
                        argSeg.set(ValueLayout.JAVA_INT, 8L, nextNotifPid) // pid
                        argSeg.set(ValueLayout.JAVA_INT, 16L, nextNotifNr) // nr
                        for (i in 0 until 6) {
                            argSeg.set(ValueLayout.JAVA_LONG, 32L + i * 8, nextNotifArgs[i])
                        }
                    }
                    return LinuxNative.SyscallResult.Success(0L)
                }

                override fun ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    request: Long,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
            }

            var createdServerPath: String? = null
            var acceptedServerFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
            val closedFds = mutableListOf<FileDescriptor<*, *, FdOwnership>>()

            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? =
                TestFileDescriptors
                .replace(20)

            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (count > 0L) {
                    buf.set(ValueLayout.JAVA_BYTE, 0L, 0xAC.toByte())
                    return LinuxNative.SyscallResult.Success(1L)
                }
                return LinuxNative.SyscallResult.Success(count)
            }

            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)

            override fun recv(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                len: Long,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(len)

            override fun poll(
                fds: MemorySegment,
                nfds: Long,
                timeout: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = nextPollResult

            override fun ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                request: Long,
                arg: MemorySegment,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                createdServerPath = socketPath
                return TestFileDescriptors
                    .replace(99)
            }

            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                acceptedServerFd = serverFd
                return TestFileDescriptors
                    .replace(100)
            }

            override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
                TestFileDescriptors
                .replace(101)

            override fun sendDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
                fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
            ): Boolean = true

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedFds.add(fd)
            }
        }

    @Nested
    @DisplayName("ProfilerSessionHandler Isolated Mock Testing (profiler/AGENTS.md Section 2)")
    inner class ProfilerSessionHandlerIsolatedMockTesting {
        @Test
        fun `Session handler processes notification resolves path and notifies parent`() {
            val transport = MockTransport()
            transport.nextNotifNr = 2
            transport.nextNotifArgs[0] = 0x1000L

            val reader = MockMemoryReader()
            reader.readStringResult = "/tmp/test.txt"

            val syscallMap = mapOf(2 to "OPEN")
            val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
            val listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
            val preparation = RecordingPreparation(directProfilerPreparation(reader))
            val handler = ProfilerSessionHandler(socketFd, listenerFd, transport, syscallMap, preparation) {}
            NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val notif = notifLease.segment
                val resp = respLease.segment
                try {
                    notif.fillNotification(id = 123L, pid = 456, nr = 2, args = listOf(0x1000L))

                    val ok = with(arena) { handler.driveNotification(notif, resp, listenerFd, socketFd) }

                    assertEquals(NotifResult.HANDLED, ok)
                    assertEquals(
                        listOf(
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            0xc0182101L,
                        ),
                        transport.ioctlCalls,
                    )
                    assertEquals(1, preparation.events.size)
                    assertEquals("OPEN", preparation.events[0].syscallName)
                    assertEquals(Tid(456), preparation.events[0].tid)
                    assertEquals(listOf("/tmp/test.txt"), preparation.events[0].paths)
                } finally {
                    notifLease.retire()
                    respLease.retire()
                }
            }
        }

        @Test
        fun `Path resolution correctly resolves relative paths using cwd and dirfd`() {
            val transport = MockTransport()
            transport.nextNotifNr = 257 // OPENAT
            transport.nextNotifArgs[0] = -100L // dirfd = AT_FDCWD
            transport.nextNotifArgs[1] = 0x1000L // path address

            val reader = MockMemoryReader()
            reader.readStringResult = "relative.txt"
            reader.resolveLinkResult = "/home/user"

            val syscallMap = mapOf(257 to "OPENAT")
            val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
            val listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
            val preparation = RecordingPreparation(directProfilerPreparation(reader))
            val handler = ProfilerSessionHandler(socketFd, listenerFd, transport, syscallMap, preparation) {}
            NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val notif = notifLease.segment
                val resp = respLease.segment
                try {
                    notif.fillNotification(id = 123L, pid = 456, nr = 257, args = listOf(-100L, 0x1000L))

                    val ok = with(arena) { handler.driveNotification(notif, resp, listenerFd, socketFd) }

                    assertEquals(NotifResult.HANDLED, ok)
                    assertEquals(
                        listOf(
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            0xc0182101L,
                        ),
                        transport.ioctlCalls,
                    )
                    assertEquals(1, preparation.events.size)
                    assertEquals(listOf("/home/user/relative.txt"), preparation.events[0].paths)
                } finally {
                    notifLease.retire()
                    respLease.retire()
                }
            }
        }
    }
}
