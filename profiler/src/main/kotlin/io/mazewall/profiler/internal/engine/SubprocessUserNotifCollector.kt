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
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.internal.ProfilerSyscallCatalog
import io.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import io.mazewall.profiler.internal.stackslot.SlotBindingKind
import io.mazewall.profiler.internal.stackslot.StackSlotClassFileLineResolver
import io.mazewall.profiler.internal.stackslot.StackSlotFrame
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
    memoryReader: ProfilerMemoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
    socketKindOverride: ((Tid, Int, Long, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>) -> SocketKind)? = null,
    private val stackSlotReader: JvmtiStackSlotReader? = null,
    private val lineResolver: StackSlotClassFileLineResolver? = null,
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

    private data class CollectionCounters(
        val droppedEvents: Int = 0,
        val deniedIoUringAttempts: Int = 0,
        val truncatedByLimit: Boolean = false,
        val hadUninspectableOpenFlags: Boolean = false,
        val stackOriginCounts: StackSlotOriginCounts = StackSlotOriginCounts(),
        val stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = emptyMap(),
        val lastStackSlotTid: Tid? = null,
    )

    private var gateState: SessionGateState = SessionGateState.Uninitialized
    private var counters: CollectionCounters = CollectionCounters()
    private val resolver = SyscallPathResolver(memoryReader)
    private val connectResolver = ConnectAddressResolver(memoryReader)
    private val extractor =
        SubprocessSyscallExtractor(
            engine = engine,
            memoryReader = memoryReader,
            resolver = resolver,
            connectResolver = connectResolver,
            socketKindOverride = socketKindOverride,
            warnings = warnings,
            onUninspectableOpenFlags = { counters = counters.copy(hadUninspectableOpenFlags = true) },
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
        val cleanDrain = drainComplete && !counters.hadUninspectableOpenFlags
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
    private fun appendStackSlotDiagnostics() {
        val reader = stackSlotReader ?: return
        warnings.add(counters.stackOriginCounts.formatDiagnostic())
        val statsTid = counters.lastStackSlotTid
        if (statsTid != null) {
            val stats = reader.readSaturationStats(statsTid)
            if (stats != null && stats.hasOverflow()) {
                warnings.add(stats.formatWarning())
            }
        }
        warnings.add(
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
                    val obs = extractor.extractObservation(notifFd, notif, syscall)
                    if (obs != null && stackSlotReader != null) {
                        val tid = Tid(notif.pid)
                        readStackResult = stackSlotReader.read(tid)
                        counters = counters.copy(lastStackSlotTid = tid)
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
        if (slotResult !is StackSlotReadResult.Captured) {
            counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(slotResult))
            return
        }
        if (!isBindingCompatibleWithSyscall(slotResult.bindingKind, syscall, notif) ||
            !isPrimaryOperandCompatible(slotResult.bindingKind, slotResult.primaryOperand, syscall, notif)
        ) {
            val mismatch = StackSlotReadResult.AuxiliaryMismatch(slotResult.bindingKind, syscall.name)
            counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(mismatch))
            return
        }
        counters = counters.copy(stackOriginCounts = counters.stackOriginCounts.increment(slotResult))
        if (slotResult.frames.isEmpty()) return
        val event = buildTraceEventForStack(observation, notif, syscall, slotResult.frames)
        val elements =
            slotResult.frames
                .map { frame -> buildStackTraceElement(frame) }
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

    private fun buildStackTraceElement(frame: StackSlotFrame): StackTraceElement {
        val location =
            lineResolver?.resolve(
                className = frame.owner,
                methodName = frame.name,
                descriptor = frame.descriptor,
                bci = frame.bci,
            )
        return StackTraceElement(
            frame.owner,
            frame.name,
            location?.fileName,
            location?.lineNumber ?: UNKNOWN_LINE_NUMBER,
        )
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
        private const val UNKNOWN_LINE_NUMBER = -1

        private val OPEN_FAMILY_SYSCALLS: Set<Syscall> = setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
        private val UNLINK_SYSCALLS: Set<Syscall> = setOf(Syscall.UNLINK, Syscall.UNLINKAT)
        private val MKDIR_SYSCALLS: Set<Syscall> = setOf(Syscall.MKDIR, Syscall.MKDIRAT)
        private val RMDIR_SYSCALLS: Set<Syscall> = setOf(Syscall.RMDIR, Syscall.UNLINKAT)
        private val RENAME_SYSCALLS: Set<Syscall> = setOf(Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2)
        private val CHMOD_SYSCALLS: Set<Syscall> = setOf(Syscall.CHMOD, Syscall.FCHMODAT, Syscall.FCHMODAT2)
        private val EXEC_SYSCALLS: Set<Syscall> = setOf(Syscall.EXECVE, Syscall.EXECVEAT)

        internal fun isBindingCompatibleWithSyscall(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean =
            when (bindingKind) {
                SlotBindingKind.Open0,
                SlotBindingKind.Openat0,
                -> isOpenBindingCompatible(bindingKind, syscall, notif)
                SlotBindingKind.FisOpen0,
                SlotBindingKind.FosOpen0,
                SlotBindingKind.RafOpen0,
                -> syscall in OPEN_FAMILY_SYSCALLS
                SlotBindingKind.Unlink0,
                SlotBindingKind.Unlinkat0,
                -> syscall in UNLINK_SYSCALLS
                SlotBindingKind.Mkdir0 -> syscall in MKDIR_SYSCALLS
                SlotBindingKind.Rmdir0 -> syscall in RMDIR_SYSCALLS
                SlotBindingKind.Rename0,
                SlotBindingKind.Renameat0,
                -> syscall in RENAME_SYSCALLS
                SlotBindingKind.Chmod0 -> syscall in CHMOD_SYSCALLS
                SlotBindingKind.Connect0 -> syscall == Syscall.CONNECT
                SlotBindingKind.Bind0 -> syscall == Syscall.BIND
                SlotBindingKind.ForkAndExec -> syscall in EXEC_SYSCALLS
                is SlotBindingKind.Unknown -> false
            }

        private fun isOpenBindingCompatible(
            bindingKind: SlotBindingKind,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean {
            val pathArgIndex =
                when (syscall) {
                    Syscall.OPEN -> if (bindingKind is SlotBindingKind.Openat0) -1 else 0
                    Syscall.OPENAT -> 1
                    else -> -1
                }
            return pathArgIndex >= 0 && (notif.args.getOrNull(pathArgIndex) ?: -1L) >= 0L
        }

        internal fun isPrimaryOperandCompatible(
            bindingKind: SlotBindingKind,
            primaryOperand: Long,
            syscall: Syscall,
            notif: SeccompNotification,
        ): Boolean {
            val pathArgIndex =
                when (bindingKind) {
                    SlotBindingKind.Open0 ->
                        when (syscall) {
                            Syscall.OPEN -> 0
                            Syscall.OPENAT -> 1
                            else -> null
                        }
                    SlotBindingKind.Openat0 -> if (syscall == Syscall.OPENAT) 1 else null
                    SlotBindingKind.Unlink0,
                    SlotBindingKind.Unlinkat0,
                    SlotBindingKind.Mkdir0,
                    SlotBindingKind.Rmdir0,
                    SlotBindingKind.Rename0,
                    SlotBindingKind.Renameat0,
                    SlotBindingKind.Chmod0,
                    SlotBindingKind.Connect0,
                    SlotBindingKind.Bind0,
                    SlotBindingKind.ForkAndExec,
                    SlotBindingKind.FisOpen0,
                    SlotBindingKind.FosOpen0,
                    SlotBindingKind.RafOpen0,
                    is SlotBindingKind.Unknown,
                    -> return true
                }
            return pathArgIndex != null && (primaryOperand == 0L || primaryOperand == notif.args.getOrNull(pathArgIndex))
        }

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
