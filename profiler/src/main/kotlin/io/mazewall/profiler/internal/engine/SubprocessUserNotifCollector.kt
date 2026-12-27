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
import io.mazewall.platform.fd.Retireable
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
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.compiler.ClassifiedEndpoint
import io.mazewall.profiler.compiler.EndpointClassifier
import io.mazewall.profiler.compiler.ObservedBindKind
import io.mazewall.profiler.internal.ProfilerSyscallCatalog
import io.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import io.mazewall.profiler.internal.stackslot.StackSlotOriginCounts
import io.mazewall.profiler.internal.stackslot.StackSlotReadResult
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference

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
    val stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = emptyMap(),
    val stackOriginCounts: StackSlotOriginCounts = StackSlotOriginCounts(),
)

// SUPPRESSION-RATIONALE: [single-threaded-owner] Collection state (observations, warnings, stackProfile) is mutated exclusively on the collector thread; only stopStateRef/stopFdLock coordinate stop/retire handoff.
@Suppress("ConcurrentMutableStateBudget")
internal class SubprocessUserNotifCollector(
    private val engine: NativeEngine,
    arch: Arch,
    private val maxObservations: Int,
    private val ioUringMode: SubprocessIoUringMode,
    private val memoryReader: ProfilerMemoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
    private val socketKindOverride: ((Tid, Int, Long, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>) -> SocketKind)? = null,
    private val stackSlotReader: JvmtiStackSlotReader? = null,
) : Retireable {
    private sealed interface StopState {
        val readySignaled: Boolean

        data class Open(
            override val readySignaled: Boolean = false,
        ) : StopState

        data class StopRequested(
            override val readySignaled: Boolean = false,
        ) : StopState

        data class Closed(
            override val readySignaled: Boolean = false,
        ) : StopState
    }

    private val stopStateRef = AtomicReference<StopState>(StopState.Open())
    private val stopFdLock = Any()

    private val stopRequested: Boolean
        get() = stopStateRef.get() !is StopState.Open
    private val syscallByNumber: Map<Int, Syscall> = buildSyscallNumberMap(arch)
    private val observations = ArrayList<ProfileObservation>()
    private val warnings = LinkedHashSet<String>()
    private var sessionSocketCache: SocketCacheEntry? = null

    private data class CollectionCounters(
        val droppedEvents: Int = 0,
        val deniedIoUringAttempts: Int = 0,
        val truncatedByLimit: Boolean = false,
        val hadUninspectableOpenFlags: Boolean = false,
        val stackOriginCounts: StackSlotOriginCounts = StackSlotOriginCounts(),
        val stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = emptyMap(),
    )

    private var gateState: SessionGateState = SessionGateState.Uninitialized
    private var counters: CollectionCounters = CollectionCounters()
    private val resolver = SyscallPathResolver(memoryReader)
    private val connectResolver = ConnectAddressResolver(memoryReader)
    private val stopEventFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
        engine.subprocess
            .eventfd(0, NativeConstants.EFD_CLOEXEC or NativeConstants.EFD_NONBLOCK)
            .getFdOrThrow("eventfd(profiler-stop)", FileDescriptorRole.Generic)

    private fun claimReady(): Boolean =
        synchronized(stopFdLock) {
            val current = stopStateRef.get()
            if (current.readySignaled) return false
            val next =
                when (current) {
                    is StopState.Open -> current.copy(readySignaled = true)
                    is StopState.StopRequested -> current.copy(readySignaled = true)
                    is StopState.Closed -> current.copy(readySignaled = true)
                }
            stopStateRef.set(next)
            true
        }

    fun requestStop() {
        synchronized(stopFdLock) {
            val current = stopStateRef.get()
            if (current is StopState.Closed || !stopEventFd.isLiveForIo()) return
            stopStateRef.set(StopState.StopRequested(current.readySignaled))
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(WAKEUP_COUNTER_BYTES, WAKEUP_COUNTER_BYTES)
                buf.writeLong(0L, 1L)
                while (true) {
                    val result = engine.memory.write(stopEventFd, buf, WAKEUP_COUNTER_BYTES)
                    if (result !is LinuxNative.SyscallResult.Error || result.errno != NativeConstants.EINTR) {
                        break
                    }
                }
            }
        }
    }

    override fun retire() {
        synchronized(stopFdLock) {
            val current = stopStateRef.get()
            if (current is StopState.Closed) return
            stopStateRef.set(StopState.Closed(current.readySignaled))
            if (stopEventFd.isLiveForIo()) {
                stopEventFd.close(engine.fileSystem)
            }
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
                    if (claimReady()) onReady()
                    drainComplete = runPollLoop(notifFd)
                }
            }
        } finally {
            val cleanup = io.mazewall.platform.fd
                .ResourceRetirement()
            cleanup.attempt { startedLatch.countDown() }
            if (claimReady()) cleanup.attempt(onReady)
            if (notifFd.isLiveForIo()) {
                cleanup.attempt { notifFd.close(engine.fileSystem) }
            }
            cleanup.attempt(::retire)
            cleanup.finish()
        }
        val cleanDrain = drainComplete && !counters.hadUninspectableOpenFlags
        if (stackSlotReader != null) {
            warnings.add(counters.stackOriginCounts.formatDiagnostic())
            warnings.add(
                "JVMTI TLS stack slot descriptors are untrusted tracee memory; require offline ADR-008 corridor-plan verification before enforcement",
            )
        }
        return SubprocessCollectionResult(
            observations = observations.toList(),
            droppedEvents = counters.droppedEvents,
            drainComplete = cleanDrain,
            deniedIoUringAttempts = counters.deniedIoUringAttempts,
            truncatedByLimit = counters.truncatedByLimit,
            warnings = warnings.toList(),
            stackProfile = counters.stackProfile,
            stackOriginCounts = counters.stackOriginCounts,
        )
    }

    context(arena: NativeArena)
    private fun runPollLoop(notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>): Boolean {
        val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2, Int.SIZE_BYTES.toLong())
        val pfdNotif = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
        val pfdStop = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
        pfdNotif.setFd(notifFd.value)
        pfdNotif.setEvents(NativeConstants.POLLIN)
        pfdStop.setFd(stopEventFd.value)
        pfdStop.setEvents(NativeConstants.POLLIN)

        val notifSeg = arena.allocate(Layouts.SECCOMP_NOTIF_SIZE, Long.SIZE_BYTES.toLong())
        val respSeg = arena.allocate(Layouts.SECCOMP_NOTIF_RESP_SIZE, Long.SIZE_BYTES.toLong())

        while (true) {
            pfdNotif.setRevents(0)
            pfdStop.setRevents(0)
            val pollRes = engine.raw.poll(pollFds, 2L, POLL_TIMEOUT_MS)
            val step =
                when (pollRes) {
                    is LinuxNative.SyscallResult.Error -> handlePollError(pollRes.errno)
                    is LinuxNative.SyscallResult.Success ->
                        if (pollRes.value == 0L) {
                            if (stopRequested) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
                        } else {
                            stepReadyPoll(notifFd, pfdNotif.getRevents(), pfdStop.getRevents(), notifSeg, respSeg)
                        }
                }
            if (step is PollStepOutcome.Exit) return step.drainComplete
        }
    }

    private fun handlePollError(errno: Int): PollStepOutcome =
        if (errno == NativeConstants.EINTR) {
            if (stopRequested) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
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
    ): PollStepOutcome {
        val reventsInt = notifRevents.toInt()
        val hasPollin = (reventsInt and NativeConstants.POLLIN.toInt()) != 0
        val hasPollhup = (reventsInt and NativeConstants.POLLHUP.toInt()) != 0
        val hasPollerr = (reventsInt and NativeConstants.POLLERR.toInt()) != 0
        val hasPollnval = (reventsInt and NativeConstants.POLLNVAL.toInt()) != 0
        val stopSignaled = ((stopRevents.toInt() and NativeConstants.POLLIN.toInt()) != 0) || stopRequested

        if (hasPollin) {
            return receiveAndHandleOnce(notifFd, notifSeg, respSeg)
        }
        return when {
            hasPollhup || hasPollnval ->
                PollStepOutcome.Exit(drainComplete = !hasPollnval && !stopRequested)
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
    ): PollStepOutcome {
        notifSeg.fill(0)
        return when (val outcome = UserNotifReceive.receiveOne(engine.raw, notifFd, notifSeg)) {
            ReceiveOutcome.Received -> {
                handleReceivedNotification(notifFd, SeccompNotifications.read(notifSeg), respSeg)
                PollStepOutcome.Continue
            }
            ReceiveOutcome.RetryAfterPoll, ReceiveOutcome.NotReady ->
                if (stopRequested) PollStepOutcome.Exit(drainComplete = false) else PollStepOutcome.Continue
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
                    processObservedSyscall(notifFd, notif, syscall, respSeg)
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
    ) {
        if (observations.size >= maxObservations) {
            counters = counters.copy(truncatedByLimit = true, droppedEvents = counters.droppedEvents + 1)
            warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
        } else {
            var readStackResult: StackSlotReadResult? = null
            UserNotifValidation.withValidatedRead(
                raw = engine.raw,
                listenerFd = notifFd,
                id = notif.id,
                onInvalid = {},
                read = {
                    val obs = extractObservation(notifFd, notif, syscall)
                    if (obs != null && stackSlotReader != null) {
                        readStackResult = stackSlotReader.read(Tid(notif.pid))
                    }
                    obs
                },
                commit = { observation, _ ->
                    if (observation != null) {
                        observations.add(observation)
                        readStackResult?.let { slotResult ->
                            recordStackSlotResult(observation, notif, syscall, slotResult)
                        }
                    }
                },
            )
        }
        sendContinue(notifFd, notif.id, respSeg)
    }

    private fun recordStackSlotResult(
        observation: ProfileObservation,
        notif: SeccompNotification,
        syscall: Syscall,
        slotResult: StackSlotReadResult,
    ) {
        counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(slotResult))
        if (slotResult !is StackSlotReadResult.Captured || slotResult.frames.isEmpty()) return
        val event = buildTraceEventForStack(observation, notif, syscall)
        val elements =
            slotResult.frames
                .map { frame -> StackTraceElement(frame.owner, frame.name, null, -1) }
                .toTypedArray()
        event.jvmStackTrace = elements
        event.stackFrameDetails =
            slotResult.frames.map { frame ->
                StackFrameDetail(
                    descriptor = frame.descriptor.ifBlank { null },
                    bci = frame.bci.takeIf { it >= 0 }?.toLong(),
                )
            }
        val existing = counters.stackProfile[event].orEmpty()
        val updated = counters.stackProfile + (event to (existing + listOf(elements)))
        counters = counters.copy(stackProfile = updated)
    }

    private fun buildTraceEventForStack(
        observation: ProfileObservation,
        notif: SeccompNotification,
        syscall: Syscall,
    ): TraceEvent {
        val tid = Tid(notif.pid)
        val syscallName = syscall.name
        val obsSyscall = observation as? ProfileObservation.Syscall
        return if (obsSyscall != null &&
            (syscall == Syscall.OPEN || syscall == Syscall.OPENAT || syscall == Syscall.OPENAT2) &&
            obsSyscall.paths.isNotEmpty() &&
            obsSyscall.openFlagsEvidence != null
        ) {
            val evidence = obsSyscall.openFlagsEvidence
            TraceEvent.Open(
                tid = tid,
                syscallName = syscallName,
                path = obsSyscall.paths.first(),
                flags = evidence.value,
                mode = 0,
                openFlagsEvidence = evidence,
            )
        } else {
            TraceEvent(
                tidValue = tid.value,
                syscallName = syscallName,
                args = notif.args,
                paths = observation.paths,
            )
        }
    }

    private fun handleIoUring(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
        respSeg: ManagedSegment,
    ): Boolean =
        when (decideIoUring(ioUringMode)) {
            IoUringDecision.DENY_WITH_EPERM -> {
                counters = counters.copy(deniedIoUringAttempts = counters.deniedIoUringAttempts + 1)
                sendError(notifFd, notif.id, NativeConstants.EPERM, respSeg)
                true
            }
            IoUringDecision.ALLOW_AND_RECORD -> {
                if (observations.size < maxObservations) {
                    val tid = Tid(notif.pid)
                    val corr = ObservationCorrelation(tid.value, tid)
                    observations.add(ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, syscall.name))
                } else {
                    counters = counters.copy(truncatedByLimit = true, droppedEvents = counters.droppedEvents + 1)
                    warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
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
    ): ProfileObservation? {
        val tid = Tid(notif.pid)
        val corr = ObservationCorrelation(tid.value, tid)
        val args = notif.args
        return when (syscall) {
            Syscall.SOCKET -> extractSocket(corr, args)
            Syscall.CONNECT -> extractConnect(notifFd, corr, tid, notif.id, args)
            Syscall.BIND -> extractBind(notifFd, corr, tid, notif.id, args)
            Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2 -> extractOpen(corr, tid, syscall, args)
            Syscall.EXECVE, Syscall.EXECVEAT -> extractExec(corr, tid, syscall, args)
            else -> extractPathBearing(corr, tid, syscall, args)
        }
    }

    private fun extractSocket(
        corr: ObservationCorrelation,
        args: LongArray,
    ): ProfileObservation {
        val domain = args.getOrNull(0)?.toInt()
        val type = args.getOrNull(1)?.toInt()
        val protocol = args.getOrNull(2)?.toInt()
        val kind = SubprocessSocketInspector.classifySocket(domain, type, protocol)
        sessionSocketCache =
            if (kind == SocketKind.Unknown) {
                SocketCacheEntry.Heterogeneous
            } else {
                when (val prior = sessionSocketCache) {
                    null -> SocketCacheEntry.Homogeneous(kind)
                    is SocketCacheEntry.Homogeneous -> if (prior.kind == kind) prior else SocketCacheEntry.Heterogeneous
                    SocketCacheEntry.Heterogeneous -> SocketCacheEntry.Heterogeneous
                }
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
    ): ProfileObservation {
        val resolution = connectResolver.resolveSockaddr(tid, args, Syscall.CONNECT.name)
        return when (resolution) {
            is ConnectResolution.Resolved -> {
                val baseEndpoint = resolution.endpoint
                val (tagged, protocol) =
                    if (EndpointClassifier.isLocalHost(baseEndpoint.host)) {
                        baseEndpoint to null
                    } else {
                        val sockfd = args.getOrNull(0)?.toInt() ?: -1
                        val kind = resolveSocketKind(notifFd, notifId, tid, sockfd)
                        SubprocessSocketInspector.tagEndpoint(baseEndpoint, kind) to kind.toObservedTransportProtocol()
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
        val cached = sessionSocketCache
        if (cached is SocketCacheEntry.Homogeneous) {
            if (cached.kind == SocketKind.LocalOrNetlink) {
                sessionSocketCache = SocketCacheEntry.Heterogeneous
            } else if (cached.kind != SocketKind.Unknown) {
                return cached.kind
            }
        }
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
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        corr: ObservationCorrelation,
        tid: Tid,
        notifId: Long,
        args: LongArray,
    ): ProfileObservation? {
        val decoded = connectResolver.resolveSockaddr(tid, args, Syscall.BIND.name)
        return when (decoded) {
            is ConnectResolution.Resolved ->
                when (val classified = EndpointClassifier.classify(decoded.endpoint)) {
                    is ClassifiedEndpoint.UnixPath ->
                        if (classified.path.isNotEmpty()) {
                            val resolution = PathResolution.Resolved(listOf(classified.path))
                            ProfileObservation
                                .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.CREAT.name, paths = listOf(classified.path))
                                .withPathResolution(resolution)
                        } else {
                            null
                        }
                    is ClassifiedEndpoint.UnixAbstract -> null
                    is ClassifiedEndpoint.Netlink ->
                        ProfileObservation
                            .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                            .withBindKind(ObservedBindKind.NETLINK)
                    is ClassifiedEndpoint.Inet -> {
                        val sockfd = args.getOrNull(0)?.toInt() ?: -1
                        val kind = resolveSocketKind(notifFd, notifId, tid, sockfd)
                        ProfileObservation
                            .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                            .withBindKind(socketKindToBindKind(kind))
                    }
                }
            ConnectResolution.NotApplicable -> null
            is ConnectResolution.Failed ->
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                    .withBindKind(ObservedBindKind.UNRESOLVED)
        }
    }

    private fun socketKindToBindKind(kind: SocketKind): ObservedBindKind =
        when (kind) {
            SocketKind.Tcp -> ObservedBindKind.INET_TCP
            SocketKind.Udp -> ObservedBindKind.INET_UDP
            SocketKind.Sctp,
            SocketKind.Raw,
            SocketKind.LocalOrNetlink,
            SocketKind.Unknown,
            -> ObservedBindKind.INET_OTHER
        }

    context(arena: NativeArena)
    private fun extractOpen(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): ProfileObservation? {
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val flags = resolveOpenFlags(tid, syscall, args)
        if (flags == null) {
            counters = counters.copy(hadUninspectableOpenFlags = true)
            warnings.add("${syscall.name} open flags could not be verified completely")
            return null
        }
        val evidence = OpenFlagsEvidence.Complete(flags)
        val openerExe = memoryReader.resolveExecutable(tid)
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
    ): ProfileObservation {
        val prior = sessionSocketCache
        if (prior != null) {
            sessionSocketCache = SocketCacheEntry.Heterogeneous
        }
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val execArgv = ExecArgvResolver(memoryReader).resolve(tid, syscall.name, args.toList())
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
    ): Long? =
        when (syscall) {
            Syscall.OPEN -> args.getOrNull(1)
            Syscall.OPENAT -> args.getOrNull(2)
            Syscall.OPENAT2 -> OpenHowFlagDecoder.readOpenHowFlags(memoryReader, tid, args)
            else -> null
        }

    context(arena: NativeArena)
    private fun extractPathBearing(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): ProfileObservation {
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val openerExe = if (syscall == Syscall.CREAT) memoryReader.resolveExecutable(tid) else null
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
        ): Long? = OpenHowFlagDecoder.decodeOpenHowFlags(bytes, size)

        private fun isIoUringSyscall(syscall: Syscall): Boolean = syscall.name in ProfilerSyscallCatalog.IO_URING_SYSCALLS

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
