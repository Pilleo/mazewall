@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.SeccompNotifications
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.platform.seccomp.daemon.ReceiveOutcome
import dev.mazewall.platform.seccomp.daemon.UserNotifReceive
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.platform.socket.OpenHowFlagDecoder
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.SubprocessIoUringMode
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.api.UnattributedEventOrigin
import dev.mazewall.profiler.api.UnattributedSyscallEvent
import dev.mazewall.profiler.internal.ProfilerSyscallCatalog
import dev.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import dev.mazewall.profiler.internal.stackslot.SlotBindingKind
import dev.mazewall.profiler.internal.stackslot.StackSlotClassFileLineResolver
import dev.mazewall.profiler.internal.stackslot.StackSlotFrame
import dev.mazewall.profiler.internal.stackslot.StackSlotOriginCounts
import dev.mazewall.profiler.internal.stackslot.StackSlotReadResult
import dev.mazewall.profiler.internal.stackslot.StackSlotSaturationStats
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
    val unattributedEvents: List<UnattributedSyscallEvent> = emptyList(),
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
    private val unattributedEvents = ArrayList<UnattributedSyscallEvent>()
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
                dev.mazewall.platform.fd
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
                unattributedEvents = unattributedEvents.toList(),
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
        val snapshot =
            synchronized(snapshotLock) {
                StackSlotDiagnosticSnapshot(
                    originDiagnostic = counters.stackOriginCounts.formatDiagnostic(),
                    statsTid = counters.lastStackSlotTid,
                    latched = counters.latchedSaturationStats,
                    firstTornReason = counters.firstTornReason,
                )
            }
        addWarning(snapshot.originDiagnostic)
        if (snapshot.firstTornReason != null) {
            addWarning("JVMTI stack-slot first torn_or_unavailable reason: ${snapshot.firstTornReason}")
        }
        if (!reader.wasBootstrapLoaded() && reader.bootstrapPendingCount() > 0) {
            addWarning("JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable")
        }
        val refreshed =
            reader.readFinalSaturationStats()
                ?: snapshot.statsTid?.let { reader.readSaturationStats(it) }
        val effectiveStats =
            when {
                refreshed != null -> {
                    val merged = mergeSaturationStats(snapshot.latched, refreshed)
                    synchronized(snapshotLock) {
                        counters = counters.copy(latchedSaturationStats = merged)
                    }
                    merged
                }
                else -> snapshot.latched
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
            recordAtLimitDrop()
        } else {
            var readStackResult: StackSlotReadResult? = null
            UserNotifValidation.withValidatedRead(
                raw = engine.raw,
                listenerFd = notifFd,
                id = notif.id,
                onInvalid = {},
                read = {
                    val obs = extractor.extractObservation(notifFd, notif, syscall)
                    val reader = stackSlotReader
                    if (obs != null && reader != null) {
                        readStackResult = readAndLatchStackSlot(reader, Tid(notif.pid))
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

    private fun recordAtLimitDrop() {
        synchronized(snapshotLock) {
            counters = counters.copy(truncatedByLimit = true, droppedEvents = counters.droppedEvents + 1)
            warnings.add("USER_NOTIF observation limit reached ($maxObservations)")
        }
    }

    context(arena: NativeArena)
    private fun readAndLatchStackSlot(
        reader: JvmtiStackSlotReader,
        tid: Tid,
    ): StackSlotReadResult {
        val slotResult = reader.read(tid)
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
            latchSaturationStats(reader, tid)
        }
        return slotResult
    }

    private fun recordStackSlotResult(
        observation: ProfileObservation,
        notif: SeccompNotification,
        syscall: Syscall,
        slotResult: StackSlotReadResult,
    ) {
        if (slotResult !is StackSlotReadResult.Captured) {
            val path = observation.paths.firstOrNull()
            val event = toUnattributedEvent(syscall.name, path, slotResult)
            synchronized(snapshotLock) {
                unattributedEvents.add(event)
                val tornReason =
                    if (counters.firstTornReason == null && slotResult is StackSlotReadResult.TornOrUnavailable) {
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
            val event =
                UnattributedSyscallEvent(
                    syscall.name,
                    UnattributedEventOrigin.AUXILIARY_MISMATCH,
                    observation.paths.firstOrNull(),
                    "binding=${slotResult.bindingKind}",
                )
            synchronized(snapshotLock) {
                unattributedEvents.add(event)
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

    private fun toUnattributedEvent(
        syscallName: String,
        path: String?,
        slotResult: StackSlotReadResult,
    ): UnattributedSyscallEvent =
        when (slotResult) {
            StackSlotReadResult.Unknown -> UnattributedSyscallEvent(syscallName, UnattributedEventOrigin.UNKNOWN, path)
            StackSlotReadResult.VirtualThreadUnsupported ->
                UnattributedSyscallEvent(syscallName, UnattributedEventOrigin.VIRTUAL_THREAD_UNSUPPORTED, path)
            is StackSlotReadResult.TornOrUnavailable ->
                UnattributedSyscallEvent(syscallName, UnattributedEventOrigin.TORN_OR_UNAVAILABLE, path, slotResult.reason)
            is StackSlotReadResult.AuxiliaryMismatch ->
                UnattributedSyscallEvent(syscallName, UnattributedEventOrigin.AUXILIARY_MISMATCH, path, "binding=${slotResult.bindingKind}")
            is StackSlotReadResult.Captured -> error("unreachable: captured result passed to toUnattributedEvent")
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
        private data class StackSlotDiagnosticSnapshot(
            val originDiagnostic: String,
            val statsTid: Tid?,
            val latched: StackSlotSaturationStats?,
            val firstTornReason: String?,
        )

        private const val POLL_TIMEOUT_MS = 250
        private const val WAKEUP_COUNTER_BYTES = 8L
        private const val UNKNOWN_LINE_NUMBER = -1

        internal fun isBindingCompatibleWithSyscall(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean = StackSlotBindingCompatibility.isBindingCompatibleWithSyscall(bindingKind, syscall, notif)

        internal fun isPrimaryOperandCompatible(
            bindingKind: SlotBindingKind,
            primaryOperand: Long,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean = StackSlotBindingCompatibility.isPrimaryOperandCompatible(bindingKind, primaryOperand, syscall, notif)

        internal fun mergeSaturationStats(
            current: StackSlotSaturationStats?,
            sample: StackSlotSaturationStats,
        ): StackSlotSaturationStats = StackSlotBindingCompatibility.mergeSaturationStats(current, sample)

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
