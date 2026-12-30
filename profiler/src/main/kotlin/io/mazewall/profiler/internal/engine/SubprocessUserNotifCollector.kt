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
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.internal.ProfilerSyscallCatalog
import io.mazewall.profiler.internal.decoder.ConnectResolution
import io.mazewall.profiler.internal.decoder.OpenHowFlagDecoder
import io.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import io.mazewall.profiler.internal.stackslot.SlotBindingKind
import io.mazewall.profiler.internal.stackslot.StackSlotClassFileLineResolver
import io.mazewall.profiler.internal.stackslot.StackSlotFrame
import io.mazewall.profiler.internal.stackslot.StackSlotOriginCounts
import io.mazewall.profiler.internal.stackslot.StackSlotReadResult
import io.mazewall.profiler.internal.stackslot.StackSlotSaturationStats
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
    val saturationStats: StackSlotSaturationStats? = null,
)

// SUPPRESSION-RATIONALE: [single-threaded-owner] Collection state is mutated exclusively on the collector thread with snapshotLock guarding timeout snapshots.
@Suppress("ConcurrentMutableStateBudget")
internal class SubprocessUserNotifCollector(
    private val engine: NativeEngine,
    arch: Arch,
    private val maxObservations: Int,
    private val ioUringMode: SubprocessIoUringMode,
    memoryReader: ProfilerMemoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
    socketKindOverride: ((Tid, Int, Long, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>) -> SocketKind)? = null,
    private val stackSlotReader: JvmtiStackSlotReader? = null,
    private val lineResolver: StackSlotClassFileLineResolver? = null,
    private val onInitialChildExec: ((Tid) -> Unit)? = null,
) : Retireable {
    private sealed class StopState(
        val readySignaled: Boolean,
    ) {
        data class Open(
            val signaled: Boolean = false,
        ) : StopState(signaled)

        data class StopRequested(
            val signaled: Boolean = false,
        ) : StopState(signaled)

        data class Closed(
            val signaled: Boolean = false,
        ) : StopState(signaled)
    }

    private val stopStateRef = AtomicReference<StopState>(StopState.Open())
    private val stopFdLock = Any()

    private val stopRequested: Boolean
        get() = stopStateRef.get() !is StopState.Open
    private val syscallByNumber: Map<Int, Syscall> = buildSyscallNumberMap(arch)
    private val snapshotLock = Any()
    private val observations = ArrayList<ProfileObservation>()
    private val warnings = LinkedHashSet<String>()
    private val stackProfile = LinkedHashMap<TraceEvent, MutableList<Array<StackTraceElement>>>()
    private val extractorWarnings: MutableSet<String> =
        object : MutableSet<String> by warnings {
            override fun add(element: String): Boolean = synchronized(snapshotLock) { warnings.add(element) }

            override fun addAll(elements: Collection<String>): Boolean = synchronized(snapshotLock) { warnings.addAll(elements) }
        }

    private data class CollectionCounters(
        val droppedEvents: Int = 0,
        val deniedIoUringAttempts: Int = 0,
        val truncatedByLimit: Boolean = false,
        val hadUninspectableOpenFlags: Boolean = false,
        val stackOriginCounts: StackSlotOriginCounts = StackSlotOriginCounts(),
        val lastStackSlotTid: Tid? = null,
        val latchedSaturationStats: StackSlotSaturationStats? = null,
        val firstTornReason: String? = null,
    )

    private var gateState: SessionGateState = SessionGateState.Uninitialized
    private var counters: CollectionCounters = CollectionCounters()
    private val resolver = SyscallPathResolver(memoryReader)
    private val connectResolver = ConnectAddressResolver(memoryReader)
    private val extractor =
        SubprocessSyscallExtractor(
            engine,
            memoryReader,
            resolver,
            connectResolver,
            socketKindOverride,
            extractorWarnings,
            onUninspectableOpenFlags = { synchronized(snapshotLock) { counters = counters.copy(hadUninspectableOpenFlags = true) } },
        )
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
                    is StopState.Open -> current.copy(signaled = true)
                    is StopState.StopRequested -> current.copy(signaled = true)
                    is StopState.Closed -> current.copy(signaled = true)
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
                    appendStackSlotDiagnostics()
                }
            }
        } finally {
            val cleanup =
                io.mazewall.platform.fd
                    .ResourceRetirement()
            cleanup.attempt { startedLatch.countDown() }
            if (claimReady()) cleanup.attempt(onReady)
            if (notifFd.isLiveForIo()) {
                cleanup.attempt { notifFd.close(engine.fileSystem) }
            }
            cleanup.attempt(::retire)
            cleanup.finish()
        }
        return snapshotPartialResult(drainComplete = drainComplete)
    }

    /**
     * Thread-safe snapshot of observations, stack profiles, warnings, and saturation diagnostics
     * gathered so far. Used on post-exit drain timeout so partial evidence is not discarded.
     */
    fun snapshotPartialResult(drainComplete: Boolean = false): SubprocessCollectionResult =
        synchronized(snapshotLock) {
            val snapshotWarnings = LinkedHashSet(warnings)
            val latched = counters.latchedSaturationStats
            if (stackSlotReader != null && latched != null && latched.hasOverflow()) {
                snapshotWarnings.add(latched.formatWarning())
            }
            val cleanDrain = drainComplete && !counters.hadUninspectableOpenFlags
            val immutableStacks = LinkedHashMap<TraceEvent, List<Array<StackTraceElement>>>(stackProfile.size)
            for ((event, frames) in stackProfile) {
                immutableStacks[event] = frames.toList()
            }
            SubprocessCollectionResult(
                observations = observations.toList(),
                droppedEvents = counters.droppedEvents,
                drainComplete = cleanDrain,
                deniedIoUringAttempts = counters.deniedIoUringAttempts,
                truncatedByLimit = counters.truncatedByLimit,
                warnings = snapshotWarnings.toList(),
                stackProfile = immutableStacks,
                stackOriginCounts = counters.stackOriginCounts,
                saturationStats = counters.latchedSaturationStats,
            )
        }

    private fun addWarning(message: String): Unit = synchronized(snapshotLock) { warnings.add(message).let {} }

    context(arena: NativeArena)
    private fun latchSaturationStats(
        reader: JvmtiStackSlotReader,
        tid: Tid,
    ) {
        val sample = reader.readSaturationStats(tid) ?: return
        synchronized(snapshotLock) {
            counters = counters.copy(latchedSaturationStats = mergeSaturationStats(counters.latchedSaturationStats, sample))
        }
    }

    context(arena: NativeArena)
    private fun appendStackSlotDiagnostics() {
        val reader = stackSlotReader ?: return
        val (originDiagnostic, statsTid, latched, firstTornReason) =
            synchronized(snapshotLock) {
                Quad(
                    counters.stackOriginCounts.formatDiagnostic(),
                    counters.lastStackSlotTid,
                    counters.latchedSaturationStats,
                    counters.firstTornReason,
                )
            }
        addWarning(originDiagnostic)
        if (firstTornReason != null) {
            addWarning("JVMTI stack-slot first torn_or_unavailable reason: $firstTornReason")
        }
        if (!reader.wasBootstrapLoaded() && reader.bootstrapPendingCount() > 0) {
            addWarning("JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable")
        }
        val refreshed = statsTid?.let { reader.readSaturationStats(it) }
        val effectiveStats =
            when {
                refreshed != null -> {
                    val merged = mergeSaturationStats(latched, refreshed)
                    synchronized(snapshotLock) {
                        counters = counters.copy(latchedSaturationStats = merged)
                    }
                    merged
                }
                else -> latched
            }
        if (effectiveStats != null && effectiveStats.hasOverflow()) {
            addWarning(effectiveStats.formatWarning())
        }
        addWarning(
            "JVMTI TLS stack slot descriptors are untrusted tracee memory; require offline ADR-008 corridor-plan verification before enforcement",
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
            addWarning("USER_NOTIF poll failed with errno=$errno")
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
                addWarning("USER_NOTIF poll reported POLLERR")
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
                addWarning("USER_NOTIF listener closed unexpectedly (EBADF)")
                PollStepOutcome.Exit(drainComplete = false)
            }
            is ReceiveOutcome.Failed -> {
                addWarning("USER_NOTIF receive ioctl failed with errno=${outcome.errno}")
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
            if (gateState is SessionGateState.AwaitingInitialChildExec && nextGate is SessionGateState.ObservingChildTree) {
                onInitialChildExec?.invoke(tid)
            }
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
        val atLimit = synchronized(snapshotLock) { observations.size >= maxObservations }
        if (atLimit) {
            synchronized(snapshotLock) {
                counters = counters.copy(truncatedByLimit = true, droppedEvents = counters.droppedEvents + 1)
                warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
            }
        } else {
            var readStackResult: StackSlotReadResult? = null
            UserNotifValidation.withValidatedRead(
                raw = engine.raw,
                listenerFd = notifFd,
                id = notif.id,
                onInvalid = {},
                read = {
                    val obs = extractor.extractObservation(notifFd, notif, syscall)
                    if (obs != null && stackSlotReader != null) {
                        val tid = Tid(notif.pid)
                        val slotResult = stackSlotReader.read(tid)
                        readStackResult = slotResult
                        val shouldLatch =
                            synchronized(snapshotLock) {
                                if (slotResult !is StackSlotReadResult.Unknown || counters.lastStackSlotTid == null) {
                                    counters = counters.copy(lastStackSlotTid = tid)
                                }
                                counters.latchedSaturationStats == null ||
                                    slotResult is StackSlotReadResult.Unknown ||
                                    slotResult is StackSlotReadResult.TornOrUnavailable ||
                                    (slotResult is StackSlotReadResult.Captured && slotResult.hasOverflowOrTruncation)
                            }
                        if (shouldLatch) {
                            latchSaturationStats(stackSlotReader, tid)
                        }
                    }
                    obs
                },
                commit = { observation, _ ->
                    if (observation != null) {
                        synchronized(snapshotLock) {
                            observations.add(observation)
                        }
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
        if (slotResult !is StackSlotReadResult.Captured) {
            synchronized(snapshotLock) {
                val tornReason =
                    if (counters.firstTornReason == null && slotResult is StackSlotReadResult.TornOrUnavailable) {
                        val path = observation.paths.firstOrNull()
                        val target = if (path != null) "${syscall.name} $path" else syscall.name
                        "${slotResult.reason} ($target)"
                    } else {
                        counters.firstTornReason
                    }
                counters =
                    counters.copy(
                        stackOriginCounts = counters.stackOriginCounts.increment(slotResult),
                        firstTornReason = tornReason,
                    )
            }
            return
        }
        if (!isBindingCompatibleWithSyscall(slotResult.bindingKind, syscall, notif) ||
            !isPrimaryOperandCompatible(slotResult.bindingKind, slotResult.primaryOperand, syscall, notif)
        ) {
            val mismatch = StackSlotReadResult.AuxiliaryMismatch(slotResult.bindingKind, syscall.name)
            synchronized(snapshotLock) {
                counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(mismatch))
            }
            return
        }
        synchronized(snapshotLock) {
            counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(slotResult))
        }
        if (slotResult.frames.isEmpty()) return
        val event = buildTraceEventForStack(observation, notif, syscall, slotResult.frames)
        val elements =
            slotResult.frames
                .map { frame -> buildStackTraceElement(frame) }
                .toTypedArray()
        event.jvmStackTrace = elements
        event.stackFrameDetails =
            slotResult.frames.map { StackFrameDetail(it.descriptor.ifBlank { null }, it.bci.takeIf { b -> b >= 0 }?.toLong()) }
        synchronized(snapshotLock) {
            stackProfile.getOrPut(event) { ArrayList() }.add(elements)
        }
    }

    private fun buildStackTraceElement(frame: StackSlotFrame): StackTraceElement {
        val location = lineResolver?.resolve(frame.owner, frame.name, frame.descriptor, frame.bci)
        return StackTraceElement(frame.owner, frame.name, location?.fileName, location?.lineNumber ?: UNKNOWN_LINE_NUMBER)
    }

    private fun buildTraceEventForStack(
        observation: ProfileObservation,
        notif: SeccompNotification,
        syscall: Syscall,
        frames: List<StackSlotFrame>,
    ): TraceEvent {
        val tid = Tid(notif.pid)
        val syscallName = syscall.name
        val stackKeys = frames.map { "${it.owner}.${it.name}${it.descriptor}@${it.bci}" }
        val obsSyscall = observation as? ProfileObservation.Syscall
        if (obsSyscall != null &&
            (syscall == Syscall.OPEN || syscall == Syscall.OPENAT || syscall == Syscall.OPENAT2) &&
            obsSyscall.paths.isNotEmpty() &&
            obsSyscall.openFlagsEvidence != null
        ) {
            val evidence = obsSyscall.openFlagsEvidence
            return TraceEvent.Open(
                tid = tid,
                syscallName = syscallName,
                path = obsSyscall.paths.first(),
                flags = evidence.value,
                mode = 0,
                stackTrace = stackKeys,
                openFlagsEvidence = evidence,
            )
        }
        val event =
            TraceEvent(
                tidValue = tid.value,
                syscallName = syscallName,
                args = notif.args,
                paths = observation.paths,
                stackTrace = stackKeys,
            )
        if (event is TraceEvent.Generic && observation is ProfileObservation.Connect) {
            event.attachConnectEvidence(ConnectResolution.Resolved(observation.endpoint))
            event.transportProtocol = observation.transportProtocol
        }
        return event
    }

    private fun handleIoUring(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
        respSeg: ManagedSegment,
    ): Boolean =
        when (decideIoUring(ioUringMode)) {
            IoUringDecision.DENY_WITH_EPERM -> {
                synchronized(snapshotLock) {
                    counters = counters.copy(deniedIoUringAttempts = counters.deniedIoUringAttempts + 1)
                }
                sendError(notifFd, notif.id, NativeConstants.EPERM, respSeg)
                true
            }
            IoUringDecision.ALLOW_AND_RECORD -> {
                synchronized(snapshotLock) {
                    if (observations.size < maxObservations) {
                        val tid = Tid(notif.pid)
                        val corr = ObservationCorrelation(tid.value, tid)
                        observations.add(ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, syscall.name))
                    } else {
                        counters = counters.copy(truncatedByLimit = true, droppedEvents = counters.droppedEvents + 1)
                        warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
                    }
                }
                sendContinue(notifFd, notif.id, respSeg)
                true
            }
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
        if (result is UserNotifReplyResult.Failed) addWarning("USER_NOTIF reply ${result.operation} failed with errno=${result.errno}")
    }

    internal companion object {
        private data class Quad<A, B, C, D>(
            val first: A,
            val second: B,
            val third: C,
            val fourth: D,
        )

        private const val POLL_TIMEOUT_MS = 250
        private const val WAKEUP_COUNTER_BYTES = 8L
        private const val UNKNOWN_LINE_NUMBER = -1

        private val OPEN_AT_SYSCALLS: Set<Syscall> = setOf(Syscall.OPENAT, Syscall.OPENAT2)
        private val OPEN_FAMILY_SYSCALLS: Set<Syscall> = setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
        private val UNLINK_SYSCALLS: Set<Syscall> = setOf(Syscall.UNLINK, Syscall.UNLINKAT)
        private val RENAME_SYSCALLS: Set<Syscall> = setOf(Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2)
        private val COMPATIBLE_SYSCALLS_BY_BINDING: Map<SlotBindingKind, Set<Syscall>> =
            mapOf(
                SlotBindingKind.FisOpen0 to OPEN_FAMILY_SYSCALLS,
                SlotBindingKind.FosOpen0 to OPEN_FAMILY_SYSCALLS,
                SlotBindingKind.RafOpen0 to OPEN_FAMILY_SYSCALLS,
                SlotBindingKind.Unlink0 to UNLINK_SYSCALLS,
                SlotBindingKind.Unlinkat0 to UNLINK_SYSCALLS,
                SlotBindingKind.Mkdir0 to setOf(Syscall.MKDIR, Syscall.MKDIRAT),
                SlotBindingKind.Rmdir0 to setOf(Syscall.RMDIR, Syscall.UNLINKAT),
                SlotBindingKind.Rename0 to RENAME_SYSCALLS,
                SlotBindingKind.Renameat0 to RENAME_SYSCALLS,
                SlotBindingKind.Chmod0 to setOf(Syscall.CHMOD, Syscall.FCHMODAT, Syscall.FCHMODAT2),
                SlotBindingKind.Connect0 to setOf(Syscall.CONNECT),
                SlotBindingKind.UnixDomainConnect0 to setOf(Syscall.CONNECT),
                SlotBindingKind.Bind0 to setOf(Syscall.BIND),
                SlotBindingKind.UnixDomainBind0 to setOf(Syscall.BIND),
                SlotBindingKind.ForkAndExec to setOf(Syscall.EXECVE, Syscall.EXECVEAT),
            )

        internal fun isBindingCompatibleWithSyscall(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean =
            when (bindingKind) {
                SlotBindingKind.Open0, SlotBindingKind.Openat0 -> isOpenBindingCompatible(bindingKind, syscall, notif)
                is SlotBindingKind.Unknown -> false
                SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
                SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
                SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
                SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
                SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
                -> COMPATIBLE_SYSCALLS_BY_BINDING[bindingKind]?.contains(syscall) == true
            }

        private fun openPathArgIndex(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
        ): Int? =
            when (bindingKind) {
                SlotBindingKind.Open0 -> when (syscall) {
                    Syscall.OPEN -> 0
                    Syscall.OPENAT, Syscall.OPENAT2 -> 1
                    else -> null
                }
                SlotBindingKind.Openat0 -> if (syscall in OPEN_AT_SYSCALLS) 1 else null
                SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
                SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
                SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
                SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
                SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
                is SlotBindingKind.Unknown,
                -> null
            }

        private fun isOpenBindingCompatible(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean {
            val pathArgIndex = openPathArgIndex(bindingKind, syscall)
            val pathValid = pathArgIndex != null && (notif.args.getOrNull(pathArgIndex) ?: 0L) != 0L
            val dirfd = notif.args.getOrNull(0)?.toInt()
            val dirfdValid = syscall !in OPEN_AT_SYSCALLS || (dirfd != null && isDirfdCompatible(bindingKind, dirfd))
            return pathValid && dirfdValid
        }

        private fun isDirfdCompatible(
            bindingKind: SlotBindingKind,
            dirfd: Int,
        ): Boolean =
            when (bindingKind) {
                SlotBindingKind.Open0 -> dirfd == NativeConstants.AT_FDCWD
                SlotBindingKind.Openat0 -> dirfd >= 0
                SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
                SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
                SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
                SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
                SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
                is SlotBindingKind.Unknown,
                -> false
            }

        private fun nioMutatorPathArgIndex(syscall: Syscall): Int? =
            when (syscall) {
                Syscall.UNLINK, Syscall.MKDIR, Syscall.RMDIR, Syscall.RENAME, Syscall.CHMOD -> 0
                Syscall.UNLINKAT, Syscall.MKDIRAT, Syscall.RENAMEAT, Syscall.RENAMEAT2, Syscall.FCHMODAT, Syscall.FCHMODAT2 -> 1
                else -> null
            }

        internal fun isPrimaryOperandCompatible(
            bindingKind: SlotBindingKind,
            primaryOperand: Long,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean =
            when (bindingKind) {
                SlotBindingKind.Open0, SlotBindingKind.Openat0 -> {
                    val idx = openPathArgIndex(bindingKind, syscall)
                    idx != null && primaryOperand != 0L && primaryOperand == notif.args.getOrNull(idx)
                }
                SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
                SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
                SlotBindingKind.Chmod0,
                -> {
                    val idx = nioMutatorPathArgIndex(syscall)
                    idx != null && primaryOperand != 0L && primaryOperand == notif.args.getOrNull(idx)
                }
                SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
                SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
                SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
                is SlotBindingKind.Unknown,
                -> true
            }

        internal fun mergeSaturationStats(
            current: StackSlotSaturationStats?,
            sample: StackSlotSaturationStats,
        ): StackSlotSaturationStats =
            current?.let {
                StackSlotSaturationStats(
                    slotOverflows = maxOf(it.slotOverflows, sample.slotOverflows),
                    dictEntryOverflows = maxOf(it.dictEntryOverflows, sample.dictEntryOverflows),
                    dictStringOverflows = maxOf(it.dictStringOverflows, sample.dictStringOverflows),
                    truncatedFrames = maxOf(it.truncatedFrames, sample.truncatedFrames),
                )
            } ?: sample

        internal fun evaluateSessionGate(
            state: SessionGateState,
            notifTid: Tid,
            syscall: Syscall?,
        ): Pair<SessionGateState, GateAction> =
            when (state) {
                SessionGateState.Uninitialized -> state to GateAction.CONTINUE_AND_DISCARD
                is SessionGateState.AwaitingInitialChildExec ->
                    when {
                        notifTid == state.spawnerTid -> state to GateAction.CONTINUE_AND_DISCARD
                        syscall == Syscall.EXECVE || syscall == Syscall.EXECVEAT ->
                            SessionGateState.ObservingChildTree(state.spawnerTid) to GateAction.RECORD_AND_CONTINUE
                        else -> state to GateAction.CONTINUE_AND_DISCARD
                    }
                is SessionGateState.ObservingChildTree ->
                    if (notifTid == state.spawnerTid) state to GateAction.CONTINUE_AND_DISCARD else state to GateAction.RECORD_AND_CONTINUE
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
                    if (nr >= 0) put(nr, syscall)
                }
            }
    }
}
