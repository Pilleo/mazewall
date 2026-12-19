@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.fill
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.SeccompNotifications
import io.mazewall.platform.seccomp.UserNotifReply
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.UserNotifValidation
import io.mazewall.platform.seccomp.daemon.ReceiveOutcome
import io.mazewall.platform.seccomp.daemon.UserNotifReceive
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.compiler.ObservedTransportProtocol
import io.mazewall.profiler.internal.SockaddrDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface SessionGateState {
    data object Uninitialized : SessionGateState

    data class AwaitingInitialChildExec(
        val spawnerTid: Tid,
    ) : SessionGateState

    data class ObservingChildTree(
        val spawnerTid: Tid,
    ) : SessionGateState
}

internal enum class GateAction {
    CONTINUE_AND_DISCARD,
    RECORD_AND_CONTINUE,
}

internal enum class IoUringDecision {
    DENY_WITH_EPERM,
    ALLOW_AND_RECORD,
}

internal sealed interface PollStepOutcome {
    data object Continue : PollStepOutcome

    data class Exit(
        val drainComplete: Boolean,
    ) : PollStepOutcome
}

internal data class SubprocessCollectionResult(
    val observations: List<ProfileObservation>,
    val droppedEvents: Int,
    val drainComplete: Boolean,
    val deniedIoUringAttempts: Int,
    val truncatedByLimit: Boolean,
    val warnings: List<String>,
)

internal class SubprocessUserNotifCollector(
    private val engine: NativeEngine,
    arch: Arch,
    private val maxObservations: Int,
    private val ioUringMode: SubprocessIoUringMode,
    private val memoryReader: ProfilerMemoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
    private val socketKindOverride: ((Tid, Int, Long, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>) -> SocketKind)? = null,
) : AutoCloseable {
    private val stopRequested = AtomicBoolean(false)
    private val stopEventFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
        engine.subprocess
            .eventfd(0, NativeConstants.EFD_CLOEXEC or NativeConstants.EFD_NONBLOCK)
            .getFdOrThrow("eventfd(profiler-stop)", FileDescriptorRole.Generic)

    private val syscallByNumber: Map<Int, Syscall> = buildSyscallNumberMap(arch)
    private val observations = ArrayList<ProfileObservation>()
    private val warnings = LinkedHashSet<String>()
    private val tidSocketCache = HashMap<Tid, SocketCacheEntry>()
    private var gateState: SessionGateState = SessionGateState.Uninitialized
    private var droppedEvents = 0
    private var deniedIoUringAttempts = 0
    private var truncatedByLimit = false
    private var hadUninspectableOpenFlags = false
    private val ledger = SessionEventLedger()
    private val resolver = SyscallPathResolver(memoryReader, ledger)

    fun requestStop() {
        stopRequested.set(true)
        if (!stopEventFd.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(WAKEUP_COUNTER_BYTES, WAKEUP_COUNTER_BYTES)
            buf.writeLong(0L, 1L)
            engine.memory.write(stopEventFd, buf, WAKEUP_COUNTER_BYTES)
        }
    }

    override fun close() {
        if (stopEventFd.isLiveForIo()) {
            stopEventFd.close(engine.fileSystem)
        }
    }

    fun collect(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        spawnerTid: Tid,
        startedLatch: CountDownLatch = CountDownLatch(0),
        onReady: () -> Unit = {},
    ): SubprocessCollectionResult {
        gateState = SessionGateState.AwaitingInitialChildExec(spawnerTid)
        var drainComplete = false
        try {
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    startedLatch.countDown()
                    onReady()
                    drainComplete = runPollLoop(notifFd, arena)
                }
            }
        } finally {
            startedLatch.countDown()
            onReady()
            if (notifFd.isLiveForIo()) {
                notifFd.close(engine.fileSystem)
            }
            close()
        }
        val cleanDrain = drainComplete && !hadUninspectableOpenFlags
        return SubprocessCollectionResult(
            observations = observations.toList(),
            droppedEvents = droppedEvents,
            drainComplete = cleanDrain,
            deniedIoUringAttempts = deniedIoUringAttempts,
            truncatedByLimit = truncatedByLimit,
            warnings = warnings.toList(),
        )
    }

    context(arena: NativeArena)
    private fun runPollLoop(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        nativeArena: NativeArena,
    ): Boolean {
        val pollFds = nativeArena.allocate(Layouts.POLLFD_SIZE * 2, Int.SIZE_BYTES.toLong())
        val pfdNotif = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
        val pfdStop = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
        pfdNotif.setFd(notifFd.value)
        pfdNotif.setEvents(NativeConstants.POLLIN)
        pfdStop.setFd(stopEventFd.value)
        pfdStop.setEvents(NativeConstants.POLLIN)

        val notifSeg = nativeArena.allocate(Layouts.SECCOMP_NOTIF_SIZE, Long.SIZE_BYTES.toLong())
        val respSeg = nativeArena.allocate(Layouts.SECCOMP_NOTIF_RESP_SIZE, Long.SIZE_BYTES.toLong())

        while (true) {
            pfdNotif.setRevents(0)
            pfdStop.setRevents(0)
            val pollRes = engine.raw.poll(pollFds, 2L, POLL_TIMEOUT_MS)
            val step =
                when (pollRes) {
                    is LinuxNative.SyscallResult.Error -> handlePollError(pollRes.errno)
                    is LinuxNative.SyscallResult.Success ->
                        if (pollRes.value == 0L) {
                            if (stopRequested.get()) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
                        } else {
                            stepReadyPoll(notifFd, pfdNotif.getRevents(), pfdStop.getRevents(), notifSeg, respSeg, nativeArena)
                        }
                }
            if (step is PollStepOutcome.Exit) return step.drainComplete
        }
    }

    private fun handlePollError(errno: Int): PollStepOutcome =
        if (errno == NativeConstants.EINTR) {
            if (stopRequested.get()) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
        } else {
            warnings.add("USER_NOTIF poll failed with errno=$errno")
            PollStepOutcome.Exit(drainComplete = false)
        }

    context(arena: NativeArena)
    private fun stepReadyPoll(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifRevents: Short,
        stopRevents: Short,
        notifSeg: ManagedSegment,
        respSeg: ManagedSegment,
        nativeArena: NativeArena,
    ): PollStepOutcome {
        val reventsInt = notifRevents.toInt()
        val hasPollin = (reventsInt and NativeConstants.POLLIN.toInt()) != 0
        val hasPollhup = (reventsInt and NativeConstants.POLLHUP.toInt()) != 0
        val hasPollerr = (reventsInt and NativeConstants.POLLERR.toInt()) != 0
        val hasPollnval = (reventsInt and NativeConstants.POLLNVAL.toInt()) != 0
        val stopSignaled = ((stopRevents.toInt() and NativeConstants.POLLIN.toInt()) != 0) || stopRequested.get()

        if (hasPollin) {
            return receiveAndHandleOnce(notifFd, notifSeg, respSeg, nativeArena)
        }
        return when {
            hasPollhup || hasPollnval ->
                PollStepOutcome.Exit(drainComplete = !hasPollnval && !stopRequested.get())
            hasPollerr -> {
                warnings.add("USER_NOTIF poll reported POLLERR")
                PollStepOutcome.Exit(drainComplete = false)
            }
            stopSignaled -> PollStepOutcome.Exit(drainComplete = false)
            else -> PollStepOutcome.Continue
        }
    }

    context(arena: NativeArena)
    private fun receiveAndHandleOnce(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifSeg: ManagedSegment,
        respSeg: ManagedSegment,
        nativeArena: NativeArena,
    ): PollStepOutcome {
        notifSeg.fill(0)
        return when (val outcome = UserNotifReceive.receiveOne(engine.raw, notifFd, notifSeg)) {
            ReceiveOutcome.Received -> {
                handleReceivedNotification(notifFd, SeccompNotifications.read(notifSeg), respSeg, nativeArena)
                PollStepOutcome.Continue
            }
            ReceiveOutcome.RetryAfterPoll, ReceiveOutcome.NotReady ->
                if (stopRequested.get()) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
            ReceiveOutcome.Closed -> {
                warnings.add("USER_NOTIF listener closed unexpectedly (EBADF)")
                PollStepOutcome.Exit(drainComplete = false)
            }
            is ReceiveOutcome.Failed -> {
                warnings.add("USER_NOTIF receive ioctl failed with errno=${outcome.errno}")
                PollStepOutcome.Exit(drainComplete = false)
            }
        }
    }

    context(arena: NativeArena)
    private fun handleReceivedNotification(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        respSeg: ManagedSegment,
        nativeArena: NativeArena,
    ) {
        var replied = false
        try {
            val tid = Tid(notif.pid)
            val syscall = syscallByNumber[notif.nr]
            val (nextGate, action) = evaluateSessionGate(gateState, tid, syscall)
            gateState = nextGate
            replied =
                if (action == GateAction.CONTINUE_AND_DISCARD || syscall == null) {
                    sendContinue(notifFd, notif.id, respSeg)
                    true
                } else if (isIoUringSyscall(syscall)) {
                    handleIoUring(notifFd, notif, syscall, respSeg)
                } else {
                    processObservedSyscall(notifFd, notif, syscall, respSeg, nativeArena)
                    true
                }
        } finally {
            if (!replied) {
                sendContinue(notifFd, notif.id, respSeg)
            }
        }
    }

    context(arena: NativeArena)
    private fun processObservedSyscall(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
        respSeg: ManagedSegment,
        nativeArena: NativeArena,
    ) {
        if (observations.size >= maxObservations) {
            truncatedByLimit = true
            droppedEvents++
            warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
        } else if (UserNotifValidation.isNotificationValid(engine.raw, notifFd, notif.id, nativeArena)) {
            val observation = extractObservation(notifFd, notif, syscall, nativeArena)
            if (UserNotifValidation.isNotificationValid(engine.raw, notifFd, notif.id, nativeArena)) {
                observation?.let(observations::add)
            }
        }
        sendContinue(notifFd, notif.id, respSeg)
    }

    private fun handleIoUring(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
        respSeg: ManagedSegment,
    ): Boolean =
        when (decideIoUring(ioUringMode)) {
            IoUringDecision.DENY_WITH_EPERM -> {
                deniedIoUringAttempts++
                sendError(notifFd, notif.id, NativeConstants.EPERM, respSeg)
                true
            }
            IoUringDecision.ALLOW_AND_RECORD -> {
                if (observations.size < maxObservations) {
                    val tid = Tid(notif.pid)
                    val corr = ObservationCorrelation(tid.value, tid)
                    observations.add(ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, syscall.name))
                } else {
                    truncatedByLimit = true
                    droppedEvents++
                }
                sendContinue(notifFd, notif.id, respSeg)
                true
            }
        }

    context(arena: NativeArena)
    private fun extractObservation(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
        nativeArena: NativeArena,
    ): ProfileObservation? {
        val tid = Tid(notif.pid)
        val corr = ObservationCorrelation(tid.value, tid)
        val args = notif.args
        return when (syscall) {
            Syscall.SOCKET -> extractSocket(corr, tid, args)
            Syscall.CONNECT -> extractConnect(notifFd, corr, tid, notif.id, args, nativeArena)
            Syscall.BIND -> extractBind(corr, tid, args, nativeArena)
            Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2 -> extractOpen(corr, tid, syscall, args, nativeArena)
            Syscall.EXECVE, Syscall.EXECVEAT -> extractExec(corr, tid, syscall, args, nativeArena)
            else -> extractPathBearing(corr, tid, syscall, args, nativeArena)
        }
    }

    private fun extractSocket(
        corr: ObservationCorrelation,
        tid: Tid,
        args: LongArray,
    ): ProfileObservation {
        val domain = args.getOrNull(0)?.toInt()
        val type = args.getOrNull(1)?.toInt()
        val protocol = args.getOrNull(2)?.toInt()
        val kind = SubprocessSocketInspector.classifySocket(domain, type, protocol)
        tidSocketCache[tid] =
            when (val prior = tidSocketCache[tid]) {
                null -> SocketCacheEntry.Homogeneous(kind)
                is SocketCacheEntry.Homogeneous -> if (prior.kind == kind) prior else SocketCacheEntry.Heterogeneous
                SocketCacheEntry.Heterogeneous -> SocketCacheEntry.Heterogeneous
            }
        return ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.SOCKET.name)
    }

    context(arena: NativeArena)
    private fun extractConnect(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        corr: ObservationCorrelation,
        tid: Tid,
        notifId: Long,
        args: LongArray,
        nativeArena: NativeArena,
    ): ProfileObservation {
        val resolution = decodeConnectResolution(tid, args, nativeArena)
        return when (resolution) {
            is ConnectResolution.Resolved -> {
                val baseEndpoint = resolution.endpoint
                val (tagged, protocol) =
                    if (isLocalEndpoint(baseEndpoint)) {
                        baseEndpoint to null
                    } else {
                        val sockfd = args.getOrNull(0)?.toInt() ?: -1
                        val kind = resolveSocketKind(notifFd, notifId, tid, sockfd)
                        SubprocessSocketInspector.tagEndpoint(baseEndpoint, kind) to socketKindToProtocol(kind)
                    }
                ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, tagged).withTransportProtocol(protocol)
            }
            ConnectResolution.NotApplicable ->
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.SOCKET.name)
            is ConnectResolution.Failed ->
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.CONNECT.name)
        }
    }

    context(arena: NativeArena)
    private fun resolveSocketKind(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifId: Long,
        tid: Tid,
        sockfd: Int,
    ): SocketKind {
        val cached = tidSocketCache[tid]
        if (cached is SocketCacheEntry.Homogeneous) return cached.kind
        val exact =
            socketKindOverride?.invoke(tid, sockfd, notifId, notifFd)
                ?: SubprocessSocketInspector.inspectRemoteSocketKind(engine, notifFd, notifId, tid, sockfd)
        if (exact == SocketKind.Unknown) {
            warnings.add("could not verify socket protocol for CONNECT on fd=$sockfd (tid=${tid.value})")
        }
        return exact
    }

    context(arena: NativeArena)
    private fun extractBind(
        corr: ObservationCorrelation,
        tid: Tid,
        args: LongArray,
        nativeArena: NativeArena,
    ): ProfileObservation? {
        val decoded = decodeConnectResolution(tid, args, nativeArena)
        return when {
            decoded is ConnectResolution.Resolved && decoded.endpoint.host.startsWith("unix:") -> {
                val path = decoded.endpoint.host.removePrefix("unix:")
                if (path.isNotEmpty()) {
                    val resolution = PathResolution.Resolved(listOf(path))
                    ProfileObservation
                        .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.CREAT.name, paths = listOf(path))
                        .withPathResolution(resolution)
                } else {
                    null
                }
            }
            decoded is ConnectResolution.Resolved &&
                (decoded.endpoint.host.startsWith("unix-abstract:") || decoded.endpoint.host.startsWith("netlink:")) -> null
            decoded is ConnectResolution.NotApplicable -> null
            else -> ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
        }
    }

    context(arena: NativeArena)
    private fun decodeConnectResolution(
        tid: Tid,
        args: LongArray,
        nativeArena: NativeArena,
    ): ConnectResolution {
        val address = args.getOrNull(1)
        val length = args.getOrNull(2)?.toInt()
        if (address == null || address == 0L || length == null || length !in MIN_SOCKADDR_BYTES..SockaddrDecoder.MAX_BYTES) {
            return ConnectResolution.Failed(ConnectResolution.Reason.INVALID_ARGUMENTS, "socket address out of bounds")
        }
        val bytes = with(nativeArena) { memoryReader.readBytes(tid, address, length) }
        return if (bytes == null || bytes.size != length) {
            ConnectResolution.Failed(ConnectResolution.Reason.TRUNCATED, "partial or unreadable sockaddr")
        } else {
            SockaddrDecoder.decode(bytes)
        }
    }

    context(arena: NativeArena)
    private fun extractOpen(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        nativeArena: NativeArena,
    ): ProfileObservation? {
        val pathResolution = with(nativeArena) { resolver.resolveEvidence(tid, syscall.name, args) }
        val flags = resolveOpenFlags(tid, syscall, args, nativeArena)
        if (flags == null) {
            hadUninspectableOpenFlags = true
            warnings.add("${syscall.name} open flags could not be verified completely")
            return null
        }
        val evidence = OpenFlagsEvidence.Complete(flags)
        val openerExe = with(nativeArena) { memoryReader.resolveExecutable(tid) }
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
                openFlags = flags,
                openFlagsEvidence = evidence,
            ).withPathResolution(pathResolution)
            .withProcessContext(ExecArgvResolution.NotApplicable, openerExe)
    }

    context(arena: NativeArena)
    private fun extractExec(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        nativeArena: NativeArena,
    ): ProfileObservation {
        val pathResolution = with(nativeArena) { resolver.resolveEvidence(tid, syscall.name, args) }
        val execArgv = with(nativeArena) { ExecArgvResolver(memoryReader).resolve(tid, syscall.name, args.toList()) }
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
            ).withPathResolution(pathResolution)
            .withProcessContext(execArgv, null)
    }

    context(arena: NativeArena)
    private fun resolveOpenFlags(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        nativeArena: NativeArena,
    ): Long? =
        when (syscall) {
            Syscall.OPEN -> args.getOrNull(1)
            Syscall.OPENAT -> args.getOrNull(2)
            Syscall.OPENAT2 -> {
                val howPtr = args.getOrNull(2) ?: 0L
                val howSize = args.getOrNull(3) ?: 0L
                val bytes =
                    if (howPtr != 0L && howSize in OPEN_HOW_MIN_SIZE..PAGE_SIZE) {
                        with(nativeArena) { memoryReader.readBytes(tid, howPtr, howSize.toInt()) }
                    } else {
                        null
                    }
                decodeOpenHowFlags(bytes, howSize)
            }
            else -> null
        }

    context(arena: NativeArena)
    private fun extractPathBearing(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        nativeArena: NativeArena,
    ): ProfileObservation {
        val pathResolution = with(nativeArena) { resolver.resolveEvidence(tid, syscall.name, args) }
        val openerExe = if (syscall == Syscall.CREAT) with(nativeArena) { memoryReader.resolveExecutable(tid) } else null
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
            ).withPathResolution(pathResolution)
            .withProcessContext(ExecArgvResolution.NotApplicable, openerExe)
    }

    private fun sendContinue(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        id: Long,
        respSeg: ManagedSegment,
    ) {
        UserNotifReply.encodeContinue(respSeg, id)
        recordReplyFailure(UserNotifReply.send(engine.raw, notifFd, respSeg))
    }

    private fun sendError(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        id: Long,
        errno: Int,
        respSeg: ManagedSegment,
    ) {
        UserNotifReply.encodeError(respSeg, id, errno)
        recordReplyFailure(UserNotifReply.send(engine.raw, notifFd, respSeg))
    }

    private fun recordReplyFailure(result: UserNotifReplyResult) {
        if (result is UserNotifReplyResult.Failed) {
            warnings.add("USER_NOTIF reply ${result.operation} failed with errno=${result.errno}")
        }
    }

    internal companion object {
        private const val POLL_TIMEOUT_MS = 250
        private const val WAKEUP_COUNTER_BYTES = 8L
        private const val MIN_SOCKADDR_BYTES = 2
        private const val OPEN_HOW_MIN_SIZE = 24L
        private const val PAGE_SIZE = 4096L
        private const val FLAG_HIGH_SHIFT = 32
        private val IO_URING_SYSCALLS: Set<Syscall> =
            setOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER)

        internal fun evaluateSessionGate(
            state: SessionGateState,
            notifTid: Tid,
            syscall: Syscall?,
        ): Pair<SessionGateState, GateAction> =
            when (state) {
                SessionGateState.Uninitialized -> state to GateAction.CONTINUE_AND_DISCARD
                is SessionGateState.AwaitingInitialChildExec ->
                    if (notifTid == state.spawnerTid) {
                        state to GateAction.CONTINUE_AND_DISCARD
                    } else if (syscall == Syscall.EXECVE || syscall == Syscall.EXECVEAT) {
                        SessionGateState.ObservingChildTree(state.spawnerTid) to GateAction.RECORD_AND_CONTINUE
                    } else {
                        state to GateAction.CONTINUE_AND_DISCARD
                    }
                is SessionGateState.ObservingChildTree ->
                    if (notifTid == state.spawnerTid) {
                        state to GateAction.CONTINUE_AND_DISCARD
                    } else {
                        state to GateAction.RECORD_AND_CONTINUE
                    }
            }

        internal fun decideIoUring(mode: SubprocessIoUringMode): IoUringDecision =
            when (mode) {
                SubprocessIoUringMode.DENY -> IoUringDecision.DENY_WITH_EPERM
                SubprocessIoUringMode.ALLOW -> IoUringDecision.ALLOW_AND_RECORD
            }

        internal fun decodeOpenHowFlags(
            bytes: ByteArray?,
            size: Long,
        ): Long? {
            val minInt = OPEN_HOW_MIN_SIZE.toInt()
            return if (bytes == null || size !in OPEN_HOW_MIN_SIZE..PAGE_SIZE || bytes.size < size.toInt() || bytes.size < minInt) {
                null
            } else if (bytes.drop(minInt).any { it != 0.toByte() }) {
                null
            } else {
                val flags = ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder()).getLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt())
                if ((flags ushr FLAG_HIGH_SHIFT) != 0L) null else flags
            }
        }

        private fun isIoUringSyscall(syscall: Syscall): Boolean = syscall in IO_URING_SYSCALLS

        private fun socketKindToProtocol(kind: SocketKind): ObservedTransportProtocol? =
            when (kind) {
                SocketKind.Tcp -> ObservedTransportProtocol.TCP
                SocketKind.Udp -> ObservedTransportProtocol.UDP
                SocketKind.Sctp -> ObservedTransportProtocol.SCTP
                SocketKind.Raw, SocketKind.LocalOrNetlink, SocketKind.Unknown -> null
            }

        private fun isLocalEndpoint(endpoint: NetworkEndpoint): Boolean =
            endpoint.host.startsWith("unix:") ||
                endpoint.host.startsWith("unix-abstract:") ||
                endpoint.host.startsWith("netlink:")

        private fun buildSyscallNumberMap(arch: Arch): Map<Int, Syscall> =
            buildMap {
                for (syscall in SubprocessUserNotifFilter.TRAPPED_SYSCALLS) {
                    val nr = syscall.numberFor(arch)
                    if (nr >= 0) {
                        put(nr, syscall)
                    }
                }
            }
    }
}

private class EngineBackedMemoryReader(
    private val delegate: TraceeMemoryReader,
) : ProfilerMemoryReader {
    context(arena: NativeArena)
    override fun readString(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int,
    ): String? = with(delegate) { readString(tid, remoteAddr, maxLen) }

    context(arena: NativeArena)
    override fun readBytes(
        tid: Tid,
        remoteAddr: Long,
        len: Int,
    ): ByteArray? = with(delegate) { readBytes(tid, remoteAddr, len) }

    context(arena: NativeArena)
    override fun resolveLink(
        tid: Tid,
        link: String,
    ): String? = with(delegate) { resolveLink(tid, link) }

    context(arena: NativeArena)
    override fun resolveLinkResult(
        tid: Tid,
        link: String,
    ): TraceeMemoryReader.LinkTarget = with(delegate) { resolveLinkResult(tid, link) }

    context(arena: NativeArena)
    override fun resolveExecutable(tid: Tid): String? = normalizeExecutableTarget(resolveLinkResult(tid, "exe"))
}
