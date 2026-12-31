package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.SupervisorResponseLayout
import dev.mazewall.ffi.enforcer.SupervisorResponseSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Assertions.assertFalse
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference

internal typealias NativeResult = LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>

/** A scripted native boundary: no fake descriptor can reach a real closer or process. */
internal class SupervisorBoundaryFixture : AutoCloseable {
    val engine = MockNativeEngine()
    val sockets = MockSocketManager()
    val socket = TestFileDescriptors
        .replace<FileDescriptorRole.UnixSocket>(51000)
    val listener = TestFileDescriptors
        .replace<FileDescriptorRole.SeccompNotif>(51001)
    val replies = CopyOnWriteArrayList<KernelReply>()
    val closed = CopyOnWriteArrayList<Int>()
    val replied = CountDownLatch(1)
    private val replyThread = AtomicReference<Thread>()
    private val completion = CountDownLatch(1)
    private val sessionClosed = CountDownLatch(1)
    private val helperPoolLazy = lazy {
        SocketHelperPool(1, 64) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = NativeArena.ofConfined().use { arena -> with(arena) { SocketOperationExecutor(engine).execute(operation, socket) } }

                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    val notification = job.notification
                    val arch = Arch.fromAudit(notification.arch)
                    val kind = SupervisorNotificationRouter.classify(SyscallNumber(notification.nr), arch)
                    val path = if (kind is dev.mazewall.platform.seccomp.SupervisedKind.Open) "/tmp/task8-target" else null
                    val addr = if (kind is dev.mazewall.platform.seccomp.SupervisedKind.Connect) byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1) else null
                    val resolved = path?.let {
                        when (
                            val resolution = BypassPaths.resolveForPolicy(
                                java.nio.file.Path
                                    .of(it),
                            )
                        ) {
                            is BypassPaths.PathResolution.Resolved -> resolution.path
                            is BypassPaths.PathResolution.Missing, is BypassPaths.PathResolution.Unsafe -> null
                        }
                    }
                    val route = SupervisorNotificationRouter.evaluateFastPath(kind, resolved, path, openFlags = 0L, arch = arch)
                    job.prepared.complete(TraceeAuthoritySnapshot(0, path, resolved?.toString(), route, addr))
                    val decision = job.decision.join()
                    return when (val decided = decision.route) {
                        is SupervisorRoute.Abort -> SupervisorReplyEffect.Error(decided.errno)
                        SupervisorRoute.Continue -> SupervisorReplyEffect.Continue
                        SupervisorRoute.AskJvm -> SupervisorReplyEffect.Error(NativeConstants.EPERM)
                        SupervisorRoute.InjectFd ->
                            when (kind) {
                                is dev.mazewall.platform.seccomp.SupervisedKind.Open -> {
                                    val opened = SupervisorDescriptorResult.from(engine.fileSystem.openResult.testAcquisition(), engine)
                                    when (opened) {
                                        is SupervisorDescriptorResult.Opened -> SupervisorReplyEffect.AddFdAndReply(opened.descriptor, NewFdFlags.NONE)
                                        is SupervisorDescriptorResult.Denied -> SupervisorReplyEffect.Error(opened.errno)
                                    }
                                }
                                is dev.mazewall.platform.seccomp.SupervisedKind.Connect -> SupervisorReplyEffect.Value(0)
                                else -> SupervisorReplyEffect.Continue
                            }
                    }
                }

                override fun retire() = Unit
            }
        }
    }
    private val helperPool by helperPoolLazy
    var replyResult: NativeResult = success(0)
    var injectionResult: NativeResult = success(61)
    var decision = 1
    var responseId = 42L
    var error = 13
    var frameLength = SupervisorResponseLayout.SIZE
    var pathLength: Int? = null
    var readCount = 0
    var writeCount = 0
    var injectionAttempts = 0
    var nowNanos: Long = 1_000_000_000L

    init {
        engine.pollResult = success(1)
        engine.onPoll = { fds, _, _ ->
            val poll = PollFdSegment.of(fds)
            poll.setRevents(poll.getEvents())
            engine.pollResult
        }
        engine.memory.onWrite = { _, _, size ->
            writeCount++
            success(size)
        }
        engine.memory.onRead = { _, buffer, size ->
            readCount++
            if (size == 1L) {
                buffer.writeByte(0, 0)
            } else if (frameLength == SupervisorResponseLayout.SIZE) {
                val response = SupervisorResponseSegment.of(buffer)
                response.setId(responseId)
                response.setDecision(decision.toByte())
                response.setErrorNr(error)
                pathLength?.let { buffer.writeInt(SupervisorResponseLayout.PATH_LEN_OFFSET, it) }
            }
            success(minOf(frameLength, size))
        }
        engine.fileSystem.openResult = success(51002)
        engine.fileSystem.onClose = { fd ->
            closed += fd.value
            success(0)
        }
        engine.networking.socketResult = success(51003)
        engine.networking.acceptResult = success(51004)
        engine.process.onPidfdOpen = { _, _ -> success(51005) }
        engine.process.onPidfdGetFd = { _, _, _ -> success(51006) }
        engine.onIoctl = { _, command, buffer ->
            when (command) {
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                    replyThread.set(Thread.currentThread())
                    replies += KernelReply(
                        buffer.readLong(0),
                        buffer.readInt(16),
                        buffer.readInt(20),
                        false,
                    )
                    replied.countDown()
                    replyResult
                }
                IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD.code -> {
                    injectionAttempts++
                    if (buffer.readInt(8) and NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt() != 0) {
                        replyThread.set(Thread.currentThread())
                        replies += KernelReply(buffer.readLong(0), 0, 0, true)
                        replied.countDown()
                    }
                    injectionResult
                }
                else -> success(0)
            }
        }
    }

    fun handler(
        socketManager: SocketManager = sockets,
        admission: SupervisorAdmission = SupervisorAdmission(),
        socketHelpers: SocketHelperPool = helperPool,
        nanoTime: () -> Long = System::nanoTime,
    ) = SupervisorSessionHandler(
        socket,
        listener,
        engine,
        socketManager,
        socketHelpers,
        admission,
        BypassPaths.safeBypassPaths.map { it.toString() },
        ControlSocketOwnership.Owned,
        nanoTime,
    )

    fun awaitSessionClosed() = sessionClosed.awaitOrFail("session terminal cleanup")

    /** Worker exit follows synchronous future callbacks, reply cleanup, and the terminal transition. */
    fun awaitTerminalProcessing() {
        replied.awaitOrFail("terminal kernel operation")
        val thread = checkNotNull(replyThread.get())
        if (thread !== Thread.currentThread()) completion.awaitOrFail("reply cleanup and terminal transition")
    }

    private val memory = object : TraceeMemoryReader {
        context(arena: NativeArena)
        override fun readString(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? = if (remoteAddr == 4096L) "/tmp/task8-target" else null

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? =
            when (len) {
                24 -> ByteArray(24)
                8 -> byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1)
                else -> null
            }

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? = null
    }

    fun notification(
        arena: NativeArena,
        nr: Int,
    ): ManagedSegment {
        val buffer = arena.allocate(Layouts.SECCOMP_NOTIF)
        buffer.writeLong(0, 42)
        buffer.writeInt(8, 1)
        buffer.writeInt(16, nr)
        buffer.writeInt(20, Arch.AMD64.audit)
        val args = when (nr) {
            Arch.AMD64[Syscall.OPEN] -> longArrayOf(4096, 0, 0)
            Arch.AMD64[Syscall.OPENAT] -> longArrayOf(-100, 4096, 0, 0)
            Arch.AMD64[Syscall.OPENAT2] -> longArrayOf(-100, 4096, 8192, 24)
            Arch.AMD64[Syscall.CONNECT] -> longArrayOf(4, 8192, 8)
            Arch.AMD64[Syscall.ACCEPT], Arch.AMD64[Syscall.ACCEPT4] -> longArrayOf(4, 0, 0, 0)
            else -> longArrayOf(0, 0, 0)
        }
        args.forEachIndexed { index, value -> buffer.writeLong(32L + index * 8, value) }
        return buffer
    }

    fun context(
        arena: NativeArena,
        nr: Int = Arch.AMD64[Syscall.CLONE],
    ): SupervisorRouteContext {
        val path = if (nr in listOf(Arch.AMD64[Syscall.OPEN], Arch.AMD64[Syscall.OPENAT], Arch.AMD64[Syscall.OPENAT2])) "/tmp/task8-target" else null
        val address = byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1)
        return SupervisorRouteContext(
            JvmVerdictRequest(42, NotifHeader(nr, Tid(1), Arch.AMD64, Arch.AMD64.audit, 0, LongArray(6)), path, address),
            SyscallArguments(
                path,
                address,
                openHow = OpenHowDecode.Parsed(
                    OpenHow(
                        dev.mazewall.platform.lifecycle
                            .OpenFlags(0),
                        0,
                        0,
                    ),
                ),
            ),
            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
        )
    }

    override fun close() {
        if (helperPoolLazy.isInitialized()) helperPool.retire()
    }

    companion object {
        fun success(value: Long): NativeResult = LinuxNative.SyscallResult.Success(value)

        fun failure(errno: Int): NativeResult = LinuxNative.SyscallResult.Error(errno, -1)
    }
}

internal data class KernelReply(
    val id: Long,
    val error: Int,
    val flags: Int,
    val injected: Boolean,
)
