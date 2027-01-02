package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.readShort
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.seccomp.NotifValidated
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.platform.seccomp.daemon.ReceiveOutcome
import dev.mazewall.platform.seccomp.daemon.UserNotifReceive
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Multi-in-flight `seccomp_unotify` reactor run inside the confined `TestSupervisorDaemonMain --fd3` child.
 *
 * Guarantees O(1) `CONTINUE` bypass for `inspectorTid`/`samplerTid`, zero-IPC `futex` accounting when
 * `forwardFutex == false`, pre/post `SECCOMP_IOCTL_NOTIF_ID_VALID` TOCTOU commits, concurrent held barriers
 * with monotonic deadline watchdogs, and unconditional `CONTINUE` fallback on EOF/parent-exit/pass-through.
 */
internal class TestSupervisorDaemonMode(
    private val native: NativeEngine,
    private val clockNanos: () -> Long = System::nanoTime,
    arch: Arch = Arch.current(),
    parentPid: Int = -1,
    initialJimageFd: Int = -1,
) {
    private val futexNr: Int = Syscall.FUTEX.numberFor(arch)
    private val futexWaitvNr: Int = Syscall.FUTEX_WAITV.numberFor(arch)
    private val jimageTracker = JimageFdTracker(native, arch, parentPid, initialJimageFd)
    private val forwardRuleMaskByNr: Map<Int, Int> = buildForwardRuleMaskByNr(arch)

    @Volatile
    private var stopRequested: Boolean = false

    fun requestStop() {
        stopRequested = true
    }

    fun runLoop(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        parentPidfd: Int,
        initialBypassTids: Set<Int> = emptySet(),
        onLoopReady: () -> Unit = {},
        onEnterPassThrough: () -> Unit = {},
    ) {
        NativeArena.ofConfined().use { arena ->
            val buffers = LoopBuffers(arena)
            val ledger = NotificationLedger(initialBypassTids)
            val config = ModeConfig()
            val io = SocketChannelState()
            val ctx = LoopContext(socketFd, listenerFd, parentPidfd, buffers, ledger, config, io, onEnterPassThrough)
            onLoopReady()
            try {
                with(arena) {
                    driveUntilExit(ctx)
                }
            } finally {
                releaseAll(ctx, ledger.drainAll())
            }
        }
    }

    context(arena: NativeArena)
    private fun driveUntilExit(ctx: LoopContext) {
        while (!stopRequested) {
            val pollTimeoutMs = computePollTimeoutMs(ctx.ledger)
            val nfds = preparePollFds(ctx)
            val pollRes = ctx.runPoll(native, nfds, pollTimeoutMs)
            if (!handlePollResult(ctx, pollRes, nfds)) return
            expireDeadlines(ctx)
        }
    }

    context(arena: NativeArena)
    private fun handlePollResult(
        ctx: LoopContext,
        pollRes: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        nfds: Long,
    ): Boolean {
        var keepRunning = true
        when (pollRes) {
            is LinuxNative.SyscallResult.Error -> keepRunning = pollRes.errno == NativeConstants.EINTR
            is LinuxNative.SyscallResult.Success -> {
                if (pollRes.value > 0L) {
                    keepRunning = dispatchReadyFds(ctx, nfds.toInt())
                }
            }
        }
        return keepRunning
    }

    context(arena: NativeArena)
    private fun dispatchReadyFds(
        ctx: LoopContext,
        nfds: Int,
    ): Boolean {
        val parentSlot = nfds - 1
        if (hasReadOrHangup(ctx.buffers.pollFds, parentSlot)) return false

        if (nfds == FULL_POLL_NFDS) {
            dispatchSocketEvents(ctx)
        }
        val listenerRevents =
            ctx.buffers.pollFds
                .readShort(LISTENER_SLOT * Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET)
                .toInt()
        return when {
            (listenerRevents and NativeConstants.POLLIN.toInt()) != 0 -> drainListener(ctx)
            (listenerRevents and (NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt())) != 0 -> false
            else -> true
        }
    }

    context(arena: NativeArena)
    private fun dispatchSocketEvents(ctx: LoopContext) {
        val revents =
            ctx.buffers.pollFds
                .readShort(SOCKET_SLOT * Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET)
                .toInt()
        if ((revents and NativeConstants.POLLIN.toInt()) != 0) {
            readCommands(ctx)
        }
        if ((revents and NativeConstants.POLLOUT.toInt()) != 0) {
            flushWrites(ctx)
        }
        if ((revents and (NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt())) != 0) {
            onClientDisconnected(ctx)
        }
    }

    private fun onClientDisconnected(ctx: LoopContext) {
        ctx.config.onClientDisconnected()
        ctx.io.clearWriteQueue()
        releaseAll(ctx, ctx.ledger.drainAll())
        ctx.notifyEnterPassThroughOnce()
    }

    context(arena: NativeArena)
    private fun drainListener(ctx: LoopContext): Boolean {
        // SECCOMP_IOCTL_NOTIF_RECV ignores O_NONBLOCK and blocks when empty; receive strictly once per POLLIN wakeup.
        ctx.buffers.notifBuf.fill(0)
        return when (val outcome = UserNotifReceive.receiveOne(native.raw, ctx.listenerFd, ctx.buffers.notifBuf)) {
            ReceiveOutcome.Received -> {
                handleNotification(ctx)
                true
            }
            ReceiveOutcome.NotReady, ReceiveOutcome.RetryAfterPoll -> true
            ReceiveOutcome.Closed -> false
            is ReceiveOutcome.Failed -> {
                System.err.println("[TEST-SUPERVISOR] listener receive failed errno=${outcome.errno}")
                false
            }
        }
    }

    context(arena: NativeArena)
    private fun handleNotification(ctx: LoopContext) {
        val notif = ctx.buffers.notifBuf
        val id = notif.readLong(Layouts.SECCOMP_NOTIF_ID_OFFSET)
        val pid = notif.readInt(Layouts.SECCOMP_NOTIF_PID_OFFSET)
        val nr = notif.readInt(Layouts.SECCOMP_NOTIF_NR_OFFSET)
        if (jimageTracker.isRevocationSyscall(nr)) {
            jimageTracker.handleRevocationSyscall(nr, pid, notif)
            sendContinue(ctx, id)
            return
        }
        val ruleMask = ctx.config.ruleMask
        val bypass = ctx.config.passThrough || ruleMask == 0 || ctx.ledger.isBypassed(pid)
        val isFutex = nr == futexNr || nr == futexWaitvNr
        val interested = isFutex || ((forwardRuleMaskByNr[nr] ?: 0) and ruleMask) != 0
        when {
            bypass -> sendContinue(ctx, id)
            isFutex && !ctx.config.forwardFutex -> {
                ctx.ledger.incrementFutex(pid)
                sendContinue(ctx, id)
            }
            !interested || !ctx.config.socketOpen -> sendContinue(ctx, id)
            jimageTracker.shouldBypassPread64(nr, pid, notif.readLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET)) -> sendContinue(ctx, id)
            else -> forwardForInspection(ctx, id, pid, nr)
        }
    }

    context(arena: NativeArena)
    private fun forwardForInspection(
        ctx: LoopContext,
        id: Long,
        pid: Int,
        nr: Int,
    ) {
        val preRead = UserNotifValidation.validatePreRead(native.raw, ctx.listenerFd, id) ?: return
        val args =
            LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT) { idx ->
                ctx.buffers.notifBuf.readLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + idx * Long.SIZE_BYTES)
            }
        val isFutex = nr == futexNr || nr == futexWaitvNr
        val timeoutNanos = if (isFutex) FUTEX_IN_FLIGHT_MAX_NANOS else IN_FLIGHT_MAX_NANOS
        ctx.ledger.markInFlight(id, pid, nr, preRead, clockNanos() + timeoutNanos, failClosedOnExpiry = !isFutex)
        enqueueAndFlush(ctx, TestSupervisorProtocol.encodeEvent(SupervisorEvent.Notification(id, pid, nr, args)))
    }

    context(arena: NativeArena)
    private fun readCommands(ctx: LoopContext) {
        val res = native.memory.read(ctx.socketFd, ctx.buffers.ioReadBuf, ctx.buffers.ioReadBuf.byteSize())
        when (res) {
            is LinuxNative.SyscallResult.Success -> {
                val bytesRead = res.value.toInt()
                if (bytesRead <= 0) {
                    onClientDisconnected(ctx)
                } else {
                    val tmp = ByteArray(bytesRead)
                    ManagedSegment.copy(ctx.buffers.ioReadBuf, 0L, tmp, 0, bytesRead)
                    ctx.io.decoder.append(tmp, bytesRead)
                    processDecodedCommands(ctx)
                }
            }
            is LinuxNative.SyscallResult.Error -> {
                if (res.errno != NativeConstants.EAGAIN && res.errno != NativeConstants.EINTR) {
                    onClientDisconnected(ctx)
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun processDecodedCommands(ctx: LoopContext) {
        while (ctx.config.socketOpen) {
            val frame = ctx.io.decoder.nextFrame() ?: break
            val command = TestSupervisorProtocol.decodeCommand(frame.type, frame.payload)
            applyCommand(ctx, command)
        }
    }

    context(arena: NativeArena)
    private fun applyCommand(
        ctx: LoopContext,
        command: SupervisorCommand,
    ) {
        when (command) {
            is SupervisorCommand.SetMode -> {
                ctx.config.update(command.ruleMask, command.forwardFutex)
                if (command.resetFutexCounts) ctx.ledger.clearFutexCounts()
            }
            is SupervisorCommand.RegisterBypassTid -> ctx.ledger.setBypass(command.tid, command.enabled)
            is SupervisorCommand.ValidateAndCommit -> commitDecision(ctx, command)
            is SupervisorCommand.ReleaseNotifs -> releaseSpecific(ctx, command.notifIds)
            is SupervisorCommand.QueryFutex -> answerFutexQuery(ctx, command)
            SupervisorCommand.EnterPassThrough -> {
                ctx.config.enterPassThrough()
                releaseAll(ctx, ctx.ledger.drainAll())
                ctx.notifyEnterPassThroughOnce()
            }
            SupervisorCommand.RevokeJimageFd -> jimageTracker.revoke()
        }
    }

    context(arena: NativeArena)
    private fun commitDecision(
        ctx: LoopContext,
        command: SupervisorCommand.ValidateAndCommit,
    ) {
        if (command.decision == CommitDecision.CONTINUE_NO_ACK) {
            val _ = ctx.ledger.remove(command.notifId)
            sendContinue(ctx, command.notifId)
            return
        }
        val entry = ctx.ledger.getInFlight(command.notifId)
        val postRead = entry?.let { inFlight -> UserNotifValidation.validatePostRead(native.raw, ctx.listenerFd, inFlight.preRead) }
        val ok =
            if (postRead == null) {
                val _ = ctx.ledger.remove(command.notifId)
                false
            } else {
                applyValidatedCommit(ctx, command)
            }
        val event = if (ok) SupervisorEvent.CommitOk(command.notifId) else SupervisorEvent.CommitStale(command.notifId)
        enqueueAndFlush(ctx, TestSupervisorProtocol.encodeEvent(event))
    }

    private fun applyValidatedCommit(
        ctx: LoopContext,
        command: SupervisorCommand.ValidateAndCommit,
    ): Boolean =
        when (command.decision) {
            CommitDecision.HOLD_BARRIER -> {
                val timeoutMs = command.timeoutMs.coerceIn(MIN_BARRIER_MS, MAX_BARRIER_MS)
                val deadline = clockNanos() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
                ctx.ledger.holdBarrier(command.notifId, deadline) == SupervisorHoldBarrierOutcome.Held
            }
            CommitDecision.CONTINUE -> {
                val _ = ctx.ledger.remove(command.notifId)
                sendContinue(ctx, command.notifId)
                true
            }
            CommitDecision.FAIL_ERRNO -> {
                val _ = ctx.ledger.remove(command.notifId)
                sendFailErrno(ctx, command.notifId, command.timeoutMs)
            }
            CommitDecision.CONTINUE_NO_ACK -> error("unreachable")
        }

    private fun sendFailErrno(
        ctx: LoopContext,
        id: Long,
        errno: Int,
    ): Boolean {
        if (errno !in TestSupervisorProtocol.MIN_FAULT_ERRNO..TestSupervisorProtocol.MAX_FAULT_ERRNO ||
            errno == NativeConstants.ENOSYS
        ) {
            System.err.println("[TEST-SUPERVISOR] rejected invalid fault errno=$errno for notifId=$id; continuing")
            sendContinue(ctx, id)
            return false
        }
        UserNotifReply.encodeError(ctx.buffers.respBuf, id, errno)
        val outcome = UserNotifReply.send(native.raw, ctx.listenerFd, ctx.buffers.respBuf)
        return when (outcome) {
            UserNotifReplyResult.Sent -> true
            UserNotifReplyResult.NotificationGone -> false
            is UserNotifReplyResult.Failed -> {
                System.err.println("[TEST-SUPERVISOR] fault reply failed errno=${outcome.errno} for notifId=$id; continuing")
                sendContinue(ctx, id)
                false
            }
        }
    }

    private fun releaseSpecific(
        ctx: LoopContext,
        ids: LongArray,
    ) {
        for (id in ids) {
            if (ctx.ledger.remove(id)) {
                sendContinue(ctx, id)
            }
        }
    }

    private fun answerFutexQuery(
        ctx: LoopContext,
        command: SupervisorCommand.QueryFutex,
    ) {
        val counts = ctx.ledger.snapshotFutex(command.tids)
        enqueueAndFlush(ctx, TestSupervisorProtocol.encodeEvent(SupervisorEvent.FutexCounts(command.requestId, counts)))
    }

    private fun enqueueAndFlush(
        ctx: LoopContext,
        frame: ByteArray,
    ) {
        when (ctx.io.enqueue(frame, ctx.config.socketOpen)) {
            SupervisorEnqueueOutcome.Enqueued -> flushWrites(ctx)
            SupervisorEnqueueOutcome.RejectedSocketClosed -> Unit
        }
    }

    private fun flushWrites(ctx: LoopContext) {
        while (ctx.config.socketOpen && ctx.io.hasPendingWrites()) {
            val head = ctx.io.peekHead() ?: break
            val remaining = head.size - ctx.io.headOffset
            val writeCap =
                ctx.buffers.ioWriteBuf
                    .byteSize()
                    .toInt()
            val chunkLen = remaining.coerceAtMost(writeCap)
            ManagedSegment.copy(head, ctx.io.headOffset, ctx.buffers.ioWriteBuf, 0L, chunkLen)
            val res = native.memory.write(ctx.socketFd, ctx.buffers.ioWriteBuf, chunkLen.toLong())
            if (!handleWriteResult(ctx, res, head.size)) break
        }
    }

    private fun handleWriteResult(
        ctx: LoopContext,
        res: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        frameSize: Int,
    ): Boolean =
        when (res) {
            is LinuxNative.SyscallResult.Success -> {
                val wrote = res.value.toInt()
                if (wrote <= 0) {
                    onClientDisconnected(ctx)
                    false
                } else {
                    ctx.io.advanceWrite(wrote, frameSize)
                    true
                }
            }
            is LinuxNative.SyscallResult.Error -> {
                val retryLater = res.errno == NativeConstants.EAGAIN || res.errno == NativeConstants.EINTR
                if (!retryLater) onClientDisconnected(ctx)
                false
            }
        }

    private fun expireDeadlines(ctx: LoopContext) {
        val expired = ctx.ledger.drainExpired(clockNanos())
        for (item in expired.failClosedInFlight) {
            sendContinue(ctx, item.notifId)
        }
        releaseAll(ctx, expired.silentInFlight)
        releaseAll(ctx, expired.heldBarriers)
        if (expired.failClosedInFlight.isNotEmpty() && ctx.config.socketOpen) {
            var anyEnqueued = false
            for (item in expired.failClosedInFlight) {
                when (
                    ctx.io.enqueue(
                        TestSupervisorProtocol.encodeEvent(SupervisorEvent.InspectionExpired(item.notifId, item.pid, item.nr)),
                        ctx.config.socketOpen,
                    )
                ) {
                    SupervisorEnqueueOutcome.Enqueued -> anyEnqueued = true
                    SupervisorEnqueueOutcome.RejectedSocketClosed -> Unit
                }
            }
            if (anyEnqueued) flushWrites(ctx)
        }
    }

    private fun releaseAll(
        ctx: LoopContext,
        ids: List<Long>,
    ) {
        for (id in ids) {
            sendContinue(ctx, id)
        }
    }

    private fun sendContinue(
        ctx: LoopContext,
        id: Long,
    ) {
        UserNotifReply.encodeContinue(ctx.buffers.respBuf, id)
        val _ = UserNotifReply.send(native.raw, ctx.listenerFd, ctx.buffers.respBuf)
    }

    private fun preparePollFds(ctx: LoopContext): Long {
        val pfds = ctx.buffers.pollFds
        writePollEntry(pfds, LISTENER_SLOT, ctx.listenerFd.value, NativeConstants.POLLIN)
        return if (ctx.config.socketOpen) {
            val sockEvents =
                if (ctx.io.hasPendingWrites()) {
                    (NativeConstants.POLLIN.toInt() or NativeConstants.POLLOUT.toInt()).toShort()
                } else {
                    NativeConstants.POLLIN
                }
            writePollEntry(pfds, SOCKET_SLOT, ctx.socketFd.value, sockEvents)
            writePollEntry(pfds, PARENT_SLOT_WITH_SOCKET, ctx.parentPidfd, NativeConstants.POLLIN)
            FULL_POLL_NFDS.toLong()
        } else {
            writePollEntry(pfds, PARENT_SLOT_NO_SOCKET, ctx.parentPidfd, NativeConstants.POLLIN)
            PASS_THROUGH_POLL_NFDS.toLong()
        }
    }

    private fun writePollEntry(
        pfds: ManagedSegment,
        slot: Int,
        fd: Int,
        events: Short,
    ) {
        val off = slot * Layouts.POLLFD_SIZE
        pfds.writeInt(off + Layouts.POLLFD_FD_OFFSET, fd)
        pfds.writeShort(off + Layouts.POLLFD_EVENTS_OFFSET, events)
        pfds.writeShort(off + Layouts.POLLFD_REVENTS_OFFSET, 0)
    }

    private fun computePollTimeoutMs(ledger: NotificationLedger): Int {
        val earliest = ledger.earliestDeadlineNanos() ?: return MAX_POLL_TIMEOUT_MS
        val remainingNanos = (earliest - clockNanos()).coerceAtLeast(0L)
        val remainingMs = TimeUnit.NANOSECONDS.toMillis(remainingNanos).toInt()
        return remainingMs.coerceIn(1, MAX_POLL_TIMEOUT_MS)
    }

    private fun hasReadOrHangup(
        pfds: ManagedSegment,
        slot: Int,
    ): Boolean = pfds.readShort(slot * Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET).toInt() != 0

    internal class ModeConfig {
        private var phase: SupervisorReactorPhase = SupervisorReactorMachine.initialPhase()

        val ruleMask: Int get() = SupervisorReactorMachine.ruleMaskOf(phase)
        val forwardFutex: Boolean get() = SupervisorReactorMachine.forwardFutexOf(phase)
        val passThrough: Boolean get() = SupervisorReactorMachine.isPassThrough(phase)
        val socketOpen: Boolean get() = SupervisorReactorMachine.isSocketOpen(phase)

        fun update(
            mask: Int,
            forward: Boolean,
        ) {
            phase = SupervisorReactorMachine.onSetMode(phase, mask, forward)
        }

        fun enterPassThrough() {
            phase = SupervisorReactorMachine.onEnterPassThrough(phase)
        }

        fun onClientDisconnected() {
            phase = SupervisorReactorMachine.onClientDisconnected()
        }
    }

    internal class InFlightEntry(
        val pid: Int,
        val nr: Int,
        val preRead: NotifValidated.PreRead,
        val deadlineNanos: Long,
        val failClosedOnExpiry: Boolean,
    )

    internal class ExpiredInFlight(
        val notifId: Long,
        val pid: Int,
        val nr: Int,
    )

    internal class ExpiredNotifs(
        val failClosedInFlight: List<ExpiredInFlight>,
        val silentInFlight: List<Long>,
        val heldBarriers: List<Long>,
    )

    internal class NotificationLedger(
        initialBypassTids: Set<Int>,
    ) {
        private val bypassTids = HashSet(initialBypassTids)
        private val futexWaits = HashMap<Int, Long>()
        private val inFlight = LinkedHashMap<Long, InFlightEntry>()
        private val heldBarriers = LinkedHashMap<Long, Long>()

        fun isBypassed(tid: Int): Boolean = tid in bypassTids

        fun setBypass(
            tid: Int,
            enabled: Boolean,
        ) {
            if (enabled) bypassTids.add(tid) else bypassTids.remove(tid)
        }

        fun incrementFutex(tid: Int) {
            futexWaits[tid] = (futexWaits[tid] ?: 0L) + 1L
        }

        fun clearFutexCounts() = futexWaits.clear()

        fun snapshotFutex(tids: List<Int>): Map<Int, Long> = if (tids.isEmpty()) LinkedHashMap(futexWaits) else tids.associateWith { futexWaits[it] ?: 0L }

        fun markInFlight(
            id: Long,
            pid: Int,
            nr: Int,
            preRead: NotifValidated.PreRead,
            deadlineNanos: Long,
            failClosedOnExpiry: Boolean,
        ) {
            inFlight[id] = InFlightEntry(pid, nr, preRead, deadlineNanos, failClosedOnExpiry)
        }

        fun getInFlight(id: Long): InFlightEntry? = inFlight[id]

        fun holdBarrier(
            id: Long,
            deadlineNanos: Long,
        ): SupervisorHoldBarrierOutcome {
            val outcome = SupervisorReactorMachine.evaluateHoldBarrier(inFlight.remove(id) != null)
            if (outcome == SupervisorHoldBarrierOutcome.Held) heldBarriers[id] = deadlineNanos
            return outcome
        }

        fun recordHeldBarrier(
            id: Long,
            deadlineNanos: Long,
        ) {
            heldBarriers[id] = deadlineNanos
        }

        fun remove(id: Long): Boolean {
            val removedFlight = inFlight.remove(id) != null
            val removedHeld = heldBarriers.remove(id) != null
            return removedFlight || removedHeld
        }

        fun earliestDeadlineNanos(): Long? {
            var earliest: Long? = null
            for (deadline in heldBarriers.values) earliest = earliest?.let { earlierDeadline(it, deadline) } ?: deadline
            for (entry in inFlight.values) earliest = earliest?.let { earlierDeadline(it, entry.deadlineNanos) } ?: entry.deadlineNanos
            return earliest
        }

        fun drainExpired(nowNanos: Long): ExpiredNotifs {
            val failClosed = ArrayList<ExpiredInFlight>()
            val silent = ArrayList<Long>()
            val expiredHeld = ArrayList<Long>()
            val iter = inFlight.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                if (isDeadlineReached(nowNanos, entry.value.deadlineNanos)) {
                    if (entry.value.failClosedOnExpiry) {
                        failClosed += ExpiredInFlight(entry.key, entry.value.pid, entry.value.nr)
                    } else {
                        silent += entry.key
                    }
                    iter.remove()
                }
            }
            collectExpired(heldBarriers, nowNanos, expiredHeld) { it }
            return ExpiredNotifs(failClosed, silent, expiredHeld)
        }

        fun drainAll(): List<Long> {
            val all = ArrayList<Long>(inFlight.size + heldBarriers.size)
            all.addAll(inFlight.keys)
            all.addAll(heldBarriers.keys)
            inFlight.clear()
            heldBarriers.clear()
            return all
        }

        private fun <V> collectExpired(
            map: MutableMap<Long, V>,
            nowNanos: Long,
            out: MutableList<Long>,
            deadlineOf: (V) -> Long,
        ) {
            val iter = map.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                if (isDeadlineReached(nowNanos, deadlineOf(entry.value))) {
                    out += entry.key
                    iter.remove()
                }
            }
        }
    }

    internal class SocketChannelState {
        val decoder = TestSupervisorProtocol.FrameStreamDecoder()
        private val writeQueue = ArrayDeque<ByteArray>()
        var headOffset: Int = 0
        var droppedOutboundFrames: Long = 0L

        fun enqueue(
            frame: ByteArray,
            socketOpen: Boolean,
        ): SupervisorEnqueueOutcome =
            when (val outcome = SupervisorReactorMachine.evaluateEnqueue(socketOpen)) {
                SupervisorEnqueueOutcome.Enqueued -> {
                    writeQueue.addLast(frame)
                    outcome
                }
                SupervisorEnqueueOutcome.RejectedSocketClosed -> {
                    droppedOutboundFrames++
                    if (droppedOutboundFrames == 1L) {
                        System.err.println("[TEST-SUPERVISOR] outbound frame dropped because client socket is closed")
                    }
                    outcome
                }
            }

        fun hasPendingWrites(): Boolean = writeQueue.isNotEmpty()

        fun peekHead(): ByteArray? = writeQueue.peekFirst()

        fun advanceWrite(
            wrote: Int,
            frameSize: Int,
        ) {
            headOffset += wrote
            if (headOffset >= frameSize) {
                writeQueue.removeFirst()
                headOffset = 0
            }
        }

        fun clearWriteQueue() {
            writeQueue.clear()
            headOffset = 0
        }
    }

    private class LoopBuffers(
        arena: NativeArena,
    ) {
        val pollFds: ManagedSegment = arena.allocate(Layouts.POLLFD_SIZE * FULL_POLL_NFDS, ALIGN_8)
        val notifBuf: ManagedSegment = arena.allocate(Layouts.SECCOMP_NOTIF_SIZE, ALIGN_8)
        val respBuf: ManagedSegment = arena.allocate(Layouts.SECCOMP_NOTIF_RESP_SIZE, ALIGN_8)
        val ioReadBuf: ManagedSegment = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
        val ioWriteBuf: ManagedSegment = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
    }

    private class LoopContext(
        val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        val parentPidfd: Int,
        val buffers: LoopBuffers,
        val ledger: NotificationLedger,
        val config: ModeConfig,
        val io: SocketChannelState,
        private val onEnterPassThrough: () -> Unit,
    ) {
        private var passThroughNotified: Boolean = false

        fun notifyEnterPassThroughOnce() {
            if (!passThroughNotified) {
                passThroughNotified = true
                onEnterPassThrough()
            }
        }

        fun runPoll(
            native: NativeEngine,
            nfds: Long,
            timeoutMs: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = native.raw.poll(buffers.pollFds, nfds, timeoutMs)
    }

    internal companion object {
        private const val LISTENER_SLOT = 0
        private const val SOCKET_SLOT = 1
        private const val PARENT_SLOT_NO_SOCKET = 1
        private const val PARENT_SLOT_WITH_SOCKET = 2
        private const val PASS_THROUGH_POLL_NFDS = 2
        private const val FULL_POLL_NFDS = 3
        private const val MAX_POLL_TIMEOUT_MS = 25
        private const val MIN_BARRIER_MS = 1
        private const val MAX_BARRIER_MS = 60_000
        private const val IO_BUFFER_BYTES = 16_384L
        private const val ALIGN_8 = 8L
        private val IN_FLIGHT_MAX_NANOS = TimeUnit.SECONDS.toNanos(5L)
        private val FUTEX_IN_FLIGHT_MAX_NANOS = TimeUnit.MILLISECONDS.toNanos(25L)

        private val PATH_OPEN_SYSCALLS =
            setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2, Syscall.CREAT, Syscall.UNLINK) +
                setOf(Syscall.UNLINKAT, Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2, Syscall.MKDIR) +
                setOf(Syscall.MKDIRAT, Syscall.RMDIR, Syscall.TRUNCATE, Syscall.SOCKET) +
                setOf(Syscall.CONNECT, Syscall.FSYNC, Syscall.FDATASYNC)

        internal fun isDeadlineReached(
            nowNanos: Long,
            deadlineNanos: Long,
        ): Boolean = nowNanos - deadlineNanos >= 0L

        internal fun earlierDeadline(
            a: Long,
            b: Long,
        ): Long = if (a - b <= 0L) a else b

        internal fun buildForwardRuleMaskByNr(arch: Arch): Map<Int, Int> {
            val map = HashMap<Int, Int>()
            for (entry in TestSyscallCatalog.monitored) {
                val skip = entry == Syscall.FUTEX || entry == Syscall.FUTEX_WAITV
                if (skip) continue
                val nr = entry.numberFor(arch)
                if (nr < 0) continue
                var mask =
                    when (TestSyscallCatalog.categoryOf(entry)) {
                        TestSyscallCategory.NETWORK_SOCKET,
                        TestSyscallCategory.FILESYSTEM,
                        -> TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
                        TestSyscallCategory.PROCESS_EXEC -> TestProfilerRuntime.RULE_IO_BOUNDARY
                        TestSyscallCategory.IO_URING ->
                            TestProfilerRuntime.RULE_IO_BOUNDARY or
                                TestProfilerRuntime.RULE_NON_BLOCKING or
                                TestProfilerRuntime.RULE_BARRIER or
                                TestProfilerRuntime.RULE_BARRIER_READ
                        TestSyscallCategory.BLOCKING_SYNC,
                        TestSyscallCategory.SLEEP,
                        -> TestProfilerRuntime.RULE_NON_BLOCKING
                    }
                if (TestSyscallCatalog.isWriteLike(entry)) mask = mask or TestProfilerRuntime.RULE_BARRIER
                if (entry in PATH_OPEN_SYSCALLS) mask = mask or TestProfilerRuntime.RULE_BARRIER_OPEN
                if (TestSyscallCatalog.isReadLike(entry)) mask = mask or TestProfilerRuntime.RULE_BARRIER_READ
                map[nr] = mask
            }
            return map
        }
    }
}
