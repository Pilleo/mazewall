package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.TypedSegment
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.OwnedProcFdReopen
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import dev.mazewall.platform.lifecycle.Deadline as PlatformDeadline

internal enum class LiveStage2Scenario {
    AllowOpen0Cloexec,
    AllowOpen0ZeroFlags,
    AllowOpenatAtFdcwd,
    AllowLoweredOpenatWithOpen0,
    AllowRuntimeSupport,
    DenyWriteFlags,
    DenyBadMode,
    DenyNonAtFdcwd,
    DenyOpenSyscallOnOpenat0,
    DenyMatchUnavailable,
    DenyMatchUnsupported,
    DenyMatchCorrupt,
    DenyNullPathAddress,
    DenyOutsideRootPath,
    DenyTraversalPath,
    DenyHandlerReturnsFalse,
    DenyHandlerThrows,
    DenyHandlerCannotWidenOutsidePath,
    DenySecondCopyChangedPublication,
    DenyNotifExpiredBeforeHelper,
    DenyNotifExpiredAfterHelperOpened,
    HelperDeniesSymlinkEscape,
}

internal data class LiveStage2Outcome(
    val addFdCount: Int,
    val sendCount: Int,
    val sendErrors: List<Int>,
    val sendContinueFlagsSeen: Int,
    val lastAddFdFlags: Int,
    val lastAddFdNewFlags: Int,
    val readThroughInjectedFd: String?,
    val helperOpenCount: Int,
    val daemonClosedGenericFdCount: Int,
    val lastDaemonGenericFdClosed: Boolean,
)

internal class Stage2IoctlStats {
    val idValidCalls = AtomicInteger()
    val addFdCount = AtomicInteger()
    val sendCount = AtomicInteger()
    val sendErrors = CopyOnWriteArrayList<Int>()
    val sendContinueFlags = AtomicInteger()
    val lastAddFdFlags = AtomicInteger(-1)
    val lastAddFdNewFlags = AtomicInteger(-1)
    val readThroughInjectedFd = AtomicReference<String?>()
}

internal fun compileStage2TargetJar(workDir: Path): Path {
    val srcDir = Files.createDirectory(workDir.resolve("src"))
    val clsDir = Files.createDirectory(workDir.resolve("cls"))
    val source = srcDir.resolve("Stage2Target.java")
    Files.writeString(
        source,
        """
        public class Stage2Target implements java.util.concurrent.Callable<Integer> {
            @Override public Integer call() { return 1; }
        }
        """.trimIndent(),
    )
    val compiler = ToolProvider.getSystemJavaCompiler()
    check(compiler.run(null, null, null, "-d", clsDir.toString(), source.toString()) == 0)
    val jarPath = workDir.resolve("target.jar")
    JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
        jar.putNextEntry(JarEntry("Stage2Target.class"))
        jar.write(Files.readAllBytes(clsDir.resolve("Stage2Target.class")))
        jar.closeEntry()
    }
    return jarPath
}

internal fun buildStage2MockRaw(
    real: NativeEngine,
    listener: FileDescriptor<*, *, *>,
    workerTid: Int,
    scenario: LiveStage2Scenario,
    syscallNr: Int,
    args: LongArray,
    stats: Stage2IoctlStats,
): RawSyscallOperations =
    object : RawSyscallOperations by real.raw {
        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: ManagedSegment,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            assertSame(listener, fd)
            if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                return checkStage2IdValid(scenario, stats)
            }
            return real.raw.ioctl(fd, request, arg)
        }

        override fun <P : dev.mazewall.ffi.IoctlPayload> ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            command: IoctlCommand<P>,
            arg: TypedSegment<P>,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            assertSame(listener, fd)
            if (command.code == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                return checkStage2IdValid(scenario, stats)
            }
            return handleStage2IoctlCommand(command.code, arg.segment, workerTid, syscallNr, args, stats)
        }
    }

private fun checkStage2IdValid(
    scenario: LiveStage2Scenario,
    stats: Stage2IoctlStats,
): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
    val n = stats.idValidCalls.incrementAndGet()
    val expired =
        (scenario == LiveStage2Scenario.DenyNotifExpiredBeforeHelper && n == 1) ||
            (scenario == LiveStage2Scenario.DenyNotifExpiredAfterHelperOpened && n == 2)
    return if (expired) {
        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
    } else {
        LinuxNative.SyscallResult.Success(0L)
    }
}

private fun handleStage2IoctlCommand(
    code: Long,
    buffer: ManagedSegment,
    workerTid: Int,
    syscallNr: Int,
    args: LongArray,
    stats: Stage2IoctlStats,
): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
    when (code) {
        IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
            buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
            buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, workerTid)
            buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, syscallNr)
            buffer.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, Arch.AUDIT_ARCH_X86_64)
            args.forEachIndexed { idx, value -> buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + idx * 8L, value) }
            LinuxNative.SyscallResult.Success(0L)
        }
        IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD.code -> {
            stats.addFdCount.incrementAndGet()
            val srcFd = buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET)
            val newFlags = buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET)
            stats.lastAddFdFlags.set(buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET))
            stats.lastAddFdNewFlags.set(newFlags)
            stats.readThroughInjectedFd.set(Files.readString(Path.of("/proc/self/fd/$srcFd")))
            LinuxNative.SyscallResult.Success(srcFd.toLong())
        }
        IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
            stats.sendCount.incrementAndGet()
            stats.sendErrors.add(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
            stats.sendContinueFlags.addAndGet(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
            LinuxNative.SyscallResult.Success(0L)
        }
        else -> LinuxNative.SyscallResult.Success(0L)
    }

internal class LiveHelperRelayHarness(
    val real: NativeEngine,
    workDir: Path,
    private val helperOpenCount: AtomicInteger,
    private val daemonClosedGenericFds: CopyOnWriteArrayList<FileDescriptor<*, *, *>>,
    private val observations: HelperSecurityObservation = HelperSecurityObservation(),
) : AutoCloseable {
    private val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
    private val bootstrapObs = HelperSecurityObservation().observeAncestry(
        pid,
        dev.mazewall.platform.lifecycle
        .Tid(pid.value),
        HelperSecurityObservation.Lineage.Bootstrap,
    )
    private val procFd = PreparedPath.open(Path.of("/proc/self/fd"), real)
    private val reopen = OwnedProcFdReopen(real) { Files.readAttributes(it, BasicFileAttributes::class.java) }
    private val socketPath = workDir.resolve("stage2-helper.sock").toString()
    internal val serverSocket = RealSocketManager.createUnixServer(socketPath)
    private val acceptThread = AtomicReference<Thread?>()
    private val acceptedDaemonSockets = CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>()
    private val helperLoopThread = AtomicReference<Thread?>()
    private val closed = AtomicBoolean(false)

    val native: NativeEngine
    private val daemonChannelNative: NativeEngine
    val context: SupervisorContext
    val control: ConfinedHelperControl
    private val pool: SocketHelperPool

    init {
        val fields = bootstrapObs.ancestry.canonical
            .lineSequence()
            .filter { it.isNotEmpty() }
            .associate { it.substringBefore('=') to it.substringAfter('=') }
        val uid = fields.getValue("uid").split(',')[1].toInt()
        val gid = fields.getValue("gid").split(',')[1].toInt()
        native = object : NativeEngine by real {
            override val raw = object : RawSyscallOperations by real.raw {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    when (nr) {
                        Arch.current()[Syscall.GETSOCKOPT].toLong() -> {
                            val data = (a4 as NativeArg.MemoryArg).value
                            data.writeInt(0, pid.value)
                            data.writeInt(4, uid)
                            data.writeInt(8, gid)
                            (a5 as NativeArg.MemoryArg).value.writeInt(0, 12)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        }
        val helperPair = NativeArena.ofConfined().use { arena ->
            val result = real.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, arena.allocate(8))
            result.getFdOrThrow("stage2 helper parent", FileDescriptorRole.UnixSocket) to
                result.getFdOrThrow("stage2 helper peer", FileDescriptorRole.UnixSocket)
        }
        val parentSide = helperPair.first
        val helperSide = helperPair.second
        daemonChannelNative = object : NativeEngine by native {
            override val fileSystem = object : NativeFileSystem by native.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val result = native.fileSystem.close(fd)
                    if (fd.role == FileDescriptorRole.Generic) {
                        daemonClosedGenericFds.add(fd)
                    }
                    return result
                }
            }
        }
        val identity = ProcessIdentity(pid, bootstrapObs.identity.startTimeTicks)
        pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            object : SocketHelper {
                override val confinedIdentity: ProcessIdentity = identity

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy helper unused")

                override fun runConfined(exchange: ConfinedHelperJob) {
                    val channel = ConfinedHelperChannel(
                        daemonChannelNative,
                        parentSide,
                        { exchange.cancelled || Thread.currentThread().isInterrupted },
                        { true },
                    )
                    val io = ConfinedHelperProcessIo(
                        channel,
                        exchange,
                        {},
                        { _, _ -> },
                        { _, _ -> },
                    )
                    val deadline = ConfinedDeadline.mint(native) { 10_000_000_000L }
                    val serverThread = Thread.ofPlatform().name("stage2-helper-loop").daemon(true).start {
                        runInProcessHelperLoop(helperSide, deadline)
                    }
                    helperLoopThread.set(serverThread)
                    try {
                        while (!exchange.cancelled) {
                            val now = ConfinedDeadline.now(native)
                            val ticket = exchange.poll(now)
                            if (ticket != null) {
                                io.execute(ticket)
                            } else {
                                LockSupport.parkNanos(1_000_000L)
                            }
                        }
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }

                override fun retire() {
                    helperLoopThread.get()?.interrupt()
                    helperLoopThread.get()?.join(3000)
                    SupervisorOwnedFd(parentSide, real.fileSystem).retire()
                    SupervisorOwnedFd(helperSide, real.fileSystem).retire()
                }
            }
        }
        pool.prewarm()
        val startup = SocketHelperProcess.ConfinedStartup(bootstrapObs, bootstrapObs)
        val helperProcess = MockProcess(pid.value.toLong())
        context = SupervisorContext(
            socketPath,
            workDir,
            helperProcess,
            Thread {},
            startup,
            bootstrapObs,
            SupervisorLogTail(),
        )
        control = ConfinedHelperControl(pool, startup, native, observations)
    }

    fun setup(
        plan: PreparedHelperReadPlan,
        sessionFuture: AtomicReference<ConfinedHelperSession?>,
        binding: ConfinedBinding,
        sessionNative: NativeEngine = real,
    ) {
        val setupStarted = CountDownLatch(1)
        val thread = Thread.ofPlatform().name("stage2-daemon-accept").daemon(true).start {
            setupStarted.countDown()
            try {
                val accepted = RealSocketManager.accept(serverSocket)
                acceptedDaemonSockets.add(accepted)
                control.handle(accepted, PlatformDeadline.afterMillis(10_000))
            } catch (_: Throwable) {
                // Closed during teardown
            }
        }
        acceptThread.set(thread)
        assertTrue(setupStarted.await(5, TimeUnit.SECONDS))
        val deadline = ConfinedDeadline.mint(native) { 5_000_000_000L }
        val prep = SupervisorInstaller.prepareConfinedHelper(
            plan,
            context,
            sessionNative,
            deadline,
            { sessionFuture.set(it) },
            observations = observations,
        )
        val ready = assertIs<ConfinedHelperPreparation.Ready>(prep)
        assertEquals(binding, ready.binding)
    }

    private fun runInProcessHelperLoop(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        cap: ConfinedDeadline,
    ) {
        val channel = ConfinedHelperChannel(native, socket, { Thread.currentThread().isInterrupted }, { true })
        val roots = mutableListOf<SupervisorOwnedFd>()
        try {
            var state: ConfinedHelperState = ConfinedHelperState.Unsealed
            while (!Thread.currentThread().isInterrupted && state !is ConfinedHelperState.Terminal) {
                if (!channel.pollObservationInput(ConfinedDeadline.mint(native) { 25_000_000L })) continue
                val received = channel.receiveFrame(cap)
                val transition = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.ParentFrame(received.frame))
                state = applyHelperTransition(channel, transition, roots, received.localDeadline)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: java.util.concurrent.CancellationException) {
            // Helper loop cancelled during teardown
        } finally {
            roots.asReversed().forEach { it.retire() }
        }
    }

    private fun applyHelperTransition(
        channel: ConfinedHelperChannel,
        initial: ConfinedHelperMachine.Transition,
        roots: MutableList<SupervisorOwnedFd>,
        cap: ConfinedDeadline,
    ): ConfinedHelperState {
        var state = initial.state
        var effects = initial.effects
        while (effects.isNotEmpty()) {
            val nextEffects = mutableListOf<ConfinedHelperEffect>()
            for (effect in effects) {
                val step = applySingleEffect(channel, state, effect, roots, cap)
                state = step.first
                nextEffects += step.second
            }
            effects = nextEffects
        }
        return state
    }

    private fun applySingleEffect(
        channel: ConfinedHelperChannel,
        state: ConfinedHelperState,
        effect: ConfinedHelperEffect,
        roots: MutableList<SupervisorOwnedFd>,
        cap: ConfinedDeadline,
    ): Pair<ConfinedHelperState, List<ConfinedHelperEffect>> =
        when (effect) {
            is ConfinedHelperEffect.Send -> {
                channel.sendFrame(effect.frame, cap)
                state to emptyList()
            }
            is ConfinedHelperEffect.Validate ->
                ConfinedHelperMachine
                    .evaluate(state, ConfinedHelperEvent.SetupValidated(effect.manifest.binding, effect.deadline))
                    .let { it.state to it.effects }
            is ConfinedHelperEffect.ReceiveRoot -> {
                roots += channel.receiveDescriptor(cap)
                val event = ConfinedHelperEvent.RootAdopted((state as ConfinedHelperState.Receiving).manifest.binding, effect.capability.index, effect.deadline)
                ConfinedHelperMachine.evaluate(state, event).let { it.state to it.effects }
            }
            is ConfinedHelperEffect.Seal ->
                ConfinedHelperMachine
                    .evaluate(state, ConfinedHelperEvent.Sealed(effect.manifest.binding, effect.deadline))
                    .let { it.state to it.effects }
            is ConfinedHelperEffect.Open -> executeHelperOpenEffect(channel, state, effect, roots, cap)
            is ConfinedHelperEffect.SendResult -> state to emptyList()
            is ConfinedHelperEffect.CommitResult -> {
                val event = ConfinedHelperEvent.ReadCompleted((state as ConfinedHelperState.Ready).manifest.binding, effect.id, effect.deadline)
                ConfinedHelperMachine.evaluate(state, event).let { it.state to it.effects }
            }
            is ConfinedHelperEffect.Stop -> {
                val event = ConfinedHelperEvent.Stopped((state as ConfinedHelperState.Stopping).binding, effect.deadline)
                ConfinedHelperMachine.evaluate(state, event).let { it.state to it.effects }
            }
            is ConfinedHelperEffect.Abort -> throw effect.cause
        }

    private fun executeHelperOpenEffect(
        channel: ConfinedHelperChannel,
        initialState: ConfinedHelperState,
        effect: ConfinedHelperEffect.Open,
        roots: List<SupervisorOwnedFd>,
        cap: ConfinedDeadline,
    ): Pair<ConfinedHelperState, List<ConfinedHelperEffect>> {
        val result = openForHelper(roots, effect.request)
        if (result is SupervisorDescriptorResult.Opened) helperOpenCount.incrementAndGet()
        return when (result) {
            is SupervisorDescriptorResult.Denied -> {
                val event = ConfinedHelperEvent.Denied(effect.request.binding, effect.request.id, result.errno, effect.deadline)
                val t = ConfinedHelperMachine.evaluate(initialState, event)
                t.state to t.effects
            }
            is SupervisorDescriptorResult.Opened -> {
                var state = initialState
                val opened = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.Opened(effect.request.binding, effect.request.id, effect.deadline))
                state = opened.state
                opened.effects.filterIsInstance<ConfinedHelperEffect.Send>().forEach { channel.sendFrame(it.frame, cap) }
                val expected = channel.receiveFrame(cap).frame
                val t2 = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.ParentFrame(expected))
                state = t2.state
                check(t2.effects.single() is ConfinedHelperEffect.SendResult)
                result.descriptor.retireAfter { channel.sendDescriptor(it, cap) }
                val sentEvent = ConfinedHelperEvent.ResultSent(effect.request.binding, effect.request.id, effect.deadline)
                val t3 = ConfinedHelperMachine.evaluate(state, sentEvent)
                t3.state to t3.effects
            }
        }
    }

    private fun openForHelper(
        roots: List<SupervisorOwnedFd>,
        request: ConfinedReadRequest,
    ): SupervisorDescriptorResult {
        val root = roots[request.index]
        return when (request.purpose) {
            HelperPurpose.Application -> when (val pin = reopen.acquire(FileDescriptor.withRole(root.handle, FileDescriptorRole.OPath), request.suffix)) {
                is SupervisorDescriptorResult.Denied -> pin
                is SupervisorDescriptorResult.Opened -> pin.descriptor.produce {
                    reopen.reopenRegular(pin.descriptor, SupervisorOwnedFd(procFd.descriptor, real.fileSystem))
                }
            }
            HelperPurpose.ApplicationWrite -> reopen.openWrite(
                FileDescriptor.withRole(root.handle, FileDescriptorRole.OPath),
                request.suffix,
                request.openFlags,
                request.openMode,
            )
            HelperPurpose.RuntimeSupport -> reopen.reopenRegular(root, SupervisorOwnedFd(procFd.descriptor, real.fileSystem))
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        acceptedDaemonSockets.forEach { if (it.isLiveForIo()) SupervisorOwnedFd(it, real.fileSystem).retire() }
        acceptThread.get()?.interrupt()
        acceptThread.get()?.join(3000)
        pool.retire()
        if (serverSocket.isLiveForIo()) SupervisorOwnedFd(serverSocket, real.fileSystem).retire()
        procFd.retire()
    }
}
