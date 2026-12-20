package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.*
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame

class LiveDaemonHandoffTest {
    @Test
    fun `Live denial reports a notification that is gone`() {
        assertDenialFailure(NativeConstants.ENOENT, UserNotifReplyResult.NotificationGone)
    }

    @Test
    fun `Live denial reports a reply failure`() {
        assertDenialFailure(NativeConstants.EIO, UserNotifReplyResult.Failed(NativeConstants.EIO, UserNotifReplyResult.Operation.SEND))
    }

    private fun assertDenialFailure(
        errno: Int,
        expected: UserNotifReplyResult,
    ) {
        val real = LinuxNative.snapshot()
        val socket = real.networking
            .socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("Live reply socket", FileDescriptorRole.UnixSocket)
        val listener = real.networking
            .socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("Live reply listener", FileDescriptorRole.SeccompNotif)
        var sends = 0
        val raw = object : RawSyscallOperations by real.raw {
            override fun <P : io.mazewall.ffi.IoctlPayload> ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                command: IoctlCommand<P>,
                arg: io.mazewall.ffi.TypedSegment<P>,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertSame(listener, fd)
                assertEquals(IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code, command.code)
                sends++
                return LinuxNative.SyscallResult.Error(errno, -1L)
            }
        }
        val native = object : NativeEngine by real {
            override val raw = raw
        }
        try {
            val replies = SupervisorReplyInterpreter(
                native,
                listener,
                SupervisorExecRewriteExchange(native, socket),
            )
            NativeArena.ofConfined().use { arena ->
                val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                val response = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
                val handler = LiveListenerHandler(listener, replies)
                val work = with(arena) {
                    handler.beginNotification(notif, response, listener, socket, Deadline.afterMillis(1000))
                }
                val ready = with(arena) { work.poll() } as NotificationProgress.Ready
                assertEquals(expected, ready.reply())
                assertEquals(77L, response.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET))
                assertEquals(-NativeConstants.EPERM, response.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                assertEquals(0, response.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                work.close()
            }
            assertEquals(1, sends)
        } finally {
            real.fileSystem.close(socket)
            real.fileSystem.close(listener)
        }
    }

    @Test
    fun `admitted Live socket selects the original listener and denies notification`() {
        val real = LinuxNative.snapshot()
        val socket = real.networking
            .socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("Live test socket", FileDescriptorRole.UnixSocket)
        val listener = real.networking
            .socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("Live test listener", FileDescriptorRole.SeccompNotif)
        val sent = mutableListOf<Long>()
        val admissionCloses = AtomicInteger()
        val admission = object : LiveListenerAdmission {
            override fun close() {
                admissionCloses.incrementAndGet()
            }
        }
        val raw = object : RawSyscallOperations by real.raw {
            override fun fcntl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                cmd: Int,
                arg: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

            override fun poll(
                fds: ManagedSegment,
                nfds: Long,
                timeout: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val pfd = PollFdSegment.of(fds)
                pfd.setRevents(pfd.getEvents())
                return LinuxNative.SyscallResult.Success(1L)
            }

            override fun <P : io.mazewall.ffi.IoctlPayload> ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                command: IoctlCommand<P>,
                arg: io.mazewall.ffi.TypedSegment<P>,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertSame(listener, fd)
                sent.add(command.code)
                return LinuxNative.SyscallResult.Success(0L)
            }
        }
        val native = object : NativeEngine by real {
            override val raw = raw
        }
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
                assertSame(socket, socketFd)
                return listener
            }
        }
        var factoryCalls = 0
        var legacyCalls = 0
        lateinit var daemon: SeccompDaemonEngine
        daemon = SeccompDaemonEngine(
            "/unused/live-test.sock",
            notifHandlerFactory = { _, _ ->
                legacyCalls++
                error("Live reached Legacy factory")
            },
            engine = native,
            socketManager = sockets,
            handshakeWriter = { _, _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1L) },
            hooks = SeccompConnectionHooks(
                beforeListener = { accepted, _ ->
                    assertSame(socket, accepted)
                    PreludeOutcome.LiveListener(admission)
                },
                liveListenerFactory = { actual, actualSocket, actualListener ->
                    factoryCalls++
                    assertSame(admission, actual)
                    assertSame(socket, actualSocket)
                    assertSame(listener, actualListener)
                    val replies = SupervisorReplyInterpreter(
                        native,
                        actualListener,
                        SupervisorExecRewriteExchange(native, actualSocket),
                    )
                    val handler = LiveListenerHandler(actualListener, replies)
                    NativeArena.ofConfined().use { arena ->
                        val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                        val response = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                        notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
                        val work = with(arena) { handler.beginNotification(notif, response, actualListener, actualSocket, Deadline.afterMillis(1000)) }
                        val result = with(arena) { work.poll() } as NotificationProgress.Ready
                        result.reply()
                        assertEquals(77L, response.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET))
                        assertEquals(-1L, response.readLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET))
                        assertEquals(-NativeConstants.EPERM, response.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                        assertEquals(0, response.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                        work.close()
                    }
                    daemon.triggerGlobalShutdown("synthetic Live test")
                    handler
                },
            ),
        )
        try {
            daemon.handleConnection(socket)
            assertEquals(1, factoryCalls)
            assertEquals(0, legacyCalls)
            assertEquals(listOf(IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code), sent)
            assertEquals(1, admissionCloses.get())
        } finally {
            daemon.triggerGlobalShutdown("test cleanup")
            if (socket.isLiveForIo()) real.fileSystem.close(socket)
            if (listener.isLiveForIo()) real.fileSystem.close(listener)
        }
    }

    @Test
    fun `closing completed helper read surfaces SupervisorCloseFailure without retry`() {
        val real = LinuxNative.snapshot()
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(52801)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(52802)
        val helperHandle = TestFileDescriptors.replace<FileDescriptorRole.Generic>(52803)
        val closeCalls = AtomicInteger()
        val sent = ByteArrayOutputStream()
        var responseBytes = ByteArray(0)
        var readOffset = 0

        val memory = object : NativeMemory by real.memory {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertSame(socket, fd)
                val chunk = ByteArray(count.toInt())
                ManagedSegment.copy(buf, 0, chunk, 0, chunk.size)
                sent.writeBytes(chunk)
                if (responseBytes.isEmpty() && sent.size() >= LiveObservationProtocol.REQUEST_BYTES) {
                    val req = sent.toByteArray().copyOfRange(0, LiveObservationProtocol.REQUEST_BYTES)
                    responseBytes = LiveObservationProtocol.authorizationResponse(
                        req,
                        LiveAuthorizationVerdict.AuthorizeRead(
                            HelperPurpose.Application,
                            0,
                            "allowed.txt",
                            NativeConstants.O_CLOEXEC,
                            invocationId = 1L,
                            publicationId = 1L,
                        ),
                    )
                }
                return LinuxNative.SyscallResult.Success(count)
            }

            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertSame(socket, fd)
                if (readOffset >= responseBytes.size) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                }
                val remaining = minOf(count.toInt(), responseBytes.size - readOffset)
                val chunk = responseBytes.copyOfRange(readOffset, readOffset + remaining)
                ManagedSegment.copy(chunk, 0, buf, 0, remaining)
                readOffset += remaining
                return LinuxNative.SyscallResult.Success(remaining.toLong())
            }
        }
        val raw = object : RawSyscallOperations by real.raw {
            override fun fcntl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                cmd: Int,
                arg: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

            override fun poll(
                fds: ManagedSegment,
                nfds: Long,
                timeout: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val pfd = PollFdSegment.of(fds)
                pfd.setRevents(pfd.getEvents())
                return LinuxNative.SyscallResult.Success(1L)
            }

            override fun ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                request: Long,
                arg: ManagedSegment,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

            override fun <P : io.mazewall.ffi.IoctlPayload> ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                command: IoctlCommand<P>,
                arg: io.mazewall.ffi.TypedSegment<P>,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
        }
        val fileSystem = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (fd === helperHandle) {
                    closeCalls.incrementAndGet()
                    fd.claimForClose()
                    LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                } else {
                    real.fileSystem.close(fd)
                }
        }
        val native = object : NativeEngine by real {
            override val raw = raw
            override val memory = memory
            override val fileSystem = fileSystem
        }
        val exchange = ConfinedReadExchange(
            ConfinedReadRequest(
                ConfinedBinding(
                    io.mazewall.enforcer.internal.execution.HelperBinding(
                        io.mazewall.platform.lifecycle
                            .Pid(1),
                        1L,
                        1L,
                        "a",
                        "b",
                    ),
                    "manifest",
                ),
                1L,
                HelperPurpose.Application,
                0,
                "allowed.txt",
            ),
            ConfinedDeadline.mint(native) { 5_000_000_000L },
        )
        val finishCalls = AtomicInteger()
        var liveReadStarted = false
        val admission = object : LiveNotificationAdmission {
            override fun begin(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = 1L

            override fun finish(
                serial: Long,
                success: Boolean,
            ): Boolean {
                finishCalls.incrementAndGet()
                return !success
            }

            override fun admitPublication(
                serial: Long,
                invocationId: Long,
                publicationId: Long,
            ): Boolean = true

            override fun consumeAndFinish(
                serial: Long,
                invocationId: Long,
                publicationId: Long,
            ): Boolean {
                finishCalls.incrementAndGet()
                return true
            }

            override fun beginLiveRead(
                serial: Long,
                purpose: HelperPurpose,
                index: Int,
                suffix: String,
                deadline: ConfinedDeadline,
            ): ConfinedReadExchange {
                liveReadStarted = true
                return exchange
            }
        }
        val replies = SupervisorReplyInterpreter(
            native,
            listener,
            SupervisorExecRewriteExchange(native, socket),
        )
        val handler = LiveListenerHandler(listener, replies, native, admission, authorizeEffects = true)
        NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            val response = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
            notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 999)
            notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, Arch.AMD64.open)
            notif.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, Arch.AUDIT_ARCH_X86_64)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x2000L)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, NativeConstants.O_CLOEXEC.toLong())
            val work = with(arena) { handler.beginNotification(notif, response, listener, socket, Deadline.afterMillis(5000)) }
            while (true) {
                val p = with(arena) { work.poll() }
                check(p !is NotificationProgress.Ready) {
                    "Unexpected Ready: liveReadStarted=$liveReadStarted finishCalls=${finishCalls.get()} " +
                        "sent=${sent.size()} readOffset=$readOffset respErr=${response.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET)}"
                }
                if (liveReadStarted && p == NotificationProgress.Await) {
                    exchange.result.complete(SupervisorDescriptorResult.Opened(SupervisorOwnedFd(helperHandle, fileSystem)))
                    break
                }
            }
            val failure = assertThrows(SupervisorCloseFailure::class.java) { work.close() }
            assertEquals(NativeConstants.EIO, failure.errno)
            assertEquals(1, closeCalls.get())
            assertEquals(1, finishCalls.get())
            work.close()
            assertEquals(1, closeCalls.get())
        }
    }
}
