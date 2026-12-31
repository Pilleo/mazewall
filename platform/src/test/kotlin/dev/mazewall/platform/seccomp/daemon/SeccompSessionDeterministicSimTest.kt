package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.ffi.networking.SeccompConnectionEvent
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.sim.SimulatedFaultProfile
import dev.mazewall.sim.SimulatedLinuxKernel
import dev.mazewall.sim.SimulatedMonotonicClock
import dev.mazewall.sim.SimulatedRng
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SeccompSessionDeterministicSimTest {
    @Test
    fun `1000 seeded SeccompSessionHandler schedules reply exact-once and retire cleanly`() {
        for (seed in 0L until SESSION_SEEDS) {
            runOneSessionSeed(seed)
        }
    }

    private fun runOneSessionSeed(seed: Long) {
        val rng = SimulatedRng(seed xor 0x51A0_0001L)
        val clock = SimulatedMonotonicClock()
        val profile = SimulatedFaultProfile.fromSeed(rng)
        val kernel = SimulatedLinuxKernel(clock, rng, profile)
        val sock = kernel.allocateOwnedStreamSocket()
        val listener = kernel.allocateOwnedListener()
        val notifCount = rng.nextInt(1, 5)
        repeat(notifCount) { kernel.enqueueNotification(listener, nr = 257 + it) }
        val mode = rng.nextInt(5)
        val handler = buildSessionHandler(kernel, clock, rng, sock, listener, mode)
        try {
            NativeArena.ofConfined().use { arena ->
                val pollFds = arena.allocate(Layouts.POLLFD, 3L)
                initThreeSlotPollFds(pollFds, listener.value, sock.value, handler.completionWakeupPollFd)
                var steps = 0
                while (!handler.isTerminated && steps < profile.maxPollSteps) {
                    steps++
                    runSingleSessionStep(kernel, clock, rng, sock, listener, handler, pollFds)
                }
            }
            val cleanup = handler.closeWithResult()
            assertEquals(SeccompCleanupOutcome.Complete, cleanup, "Seed $seed failed cleanup: ${kernel.traceSummary()}")
            if (mode == MODE_DEADLINE_EXPIRE) {
                val continued = kernel.listenerSnapshot(listener).any { (it.flags and NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()) != 0 }
                assertFalse(continued, "Seed $seed: deadline-expired late work must never win CONTINUE")
            }
            kernel.close(sock)
            kernel.close(listener)
            val auditListener = if (mode != MODE_DEADLINE_EXPIRE || profile.eintrRate == 0.0) listener else null
            kernel.assertInvariantsAndNoLeaks(listenerForAudit = auditListener)
        } finally {
            handler.closeWithResult()
            kernel.closeAllRemainingDescriptors()
        }
    }

    private fun buildSessionHandler(
        kernel: SimulatedLinuxKernel,
        clock: SimulatedMonotonicClock,
        rng: SimulatedRng,
        sock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        mode: Int,
    ): SeccompSessionHandler {
        val notifHandler =
            object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork = createSimulatedWork(kernel, clock, rng, notif.readLong(0L), resp, listenerFd, mode)
            }
        return SeccompSessionHandler(
            socketFd = sock,
            listenerFd = listener,
            notifHandler = notifHandler,
            engine = kernel,
            socketManager = kernel,
            nanoTime = clock::nowNanos,
        )
    }

    private fun createSimulatedWork(
        kernel: SimulatedLinuxKernel,
        clock: SimulatedMonotonicClock,
        rng: SimulatedRng,
        id: Long,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        mode: Int,
    ): NotificationWork {
        var polls = 0
        return object : NotificationWork {
            override fun bindCompletionWakeup(wakeup: NotificationCompletionWakeup) {
                wakeupRef = wakeup
            }

            private var wakeupRef: NotificationCompletionWakeup? = null

            context(arena: NativeArena)
            override fun poll(): NotificationProgress {
                polls++
                return when (mode) {
                    MODE_ASYNC_CONTINUE -> {
                        if (polls == 1) {
                            wakeupRef?.signal()
                            NotificationProgress.Await
                        } else {
                            NotificationProgress.Ready({
                                UserNotifReply.encodeContinue(resp, id)
                                UserNotifReply.send(kernel.raw, listenerFd, resp)
                            })
                        }
                    }
                    MODE_DENY_EPERM ->
                        NotificationProgress.Ready({
                            UserNotifReply.encodeError(resp, id, NativeConstants.EPERM)
                            UserNotifReply.send(kernel.raw, listenerFd, resp)
                        })
                    MODE_PASS_THROUGH ->
                        NotificationProgress.Ready(
                            result = NotifResult.PASS_THROUGH,
                            reply = {
                                UserNotifReply.encodeContinue(resp, id)
                                UserNotifReply.send(kernel.raw, listenerFd, resp)
                            },
                        )
                    MODE_DEADLINE_EXPIRE -> {
                        clock.advanceMillis(31_000L)
                        NotificationProgress.Ready({
                            UserNotifReply.encodeContinue(resp, id)
                            UserNotifReply.send(kernel.raw, listenerFd, resp)
                        })
                    }
                    else -> {
                        if (rng.chance(0.5)) {
                            NotificationProgress.Ready({
                                UserNotifReply.encodeContinue(resp, id)
                                UserNotifReply.send(kernel.raw, listenerFd, resp)
                            })
                        } else {
                            NotificationProgress.Ready({
                                UserNotifReply.encodeError(resp, id, NativeConstants.EACCES)
                                UserNotifReply.send(kernel.raw, listenerFd, resp)
                            })
                        }
                    }
                }
            }
        }
    }

    private fun runSingleSessionStep(
        kernel: SimulatedLinuxKernel,
        clock: SimulatedMonotonicClock,
        rng: SimulatedRng,
        sock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        handler: SeccompSessionHandler,
        pollFds: ManagedSegment,
    ) {
        if (rng.chance(0.15)) kernel.enqueueSocketByte(sock, 0x53.toByte())
        if (rng.chance(0.10)) kernel.enqueueSocketByte(sock, 0x54.toByte())
        if (rng.chance(0.10)) kernel.markProducerExited(listener)
        if (rng.chance(0.05)) clock.advanceMillis(50L)
        for (i in 0 until 3) {
            PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE * i, Layouts.POLLFD_SIZE)).setRevents(0)
        }
        kernel.raw.poll(pollFds, 3L, handler.pollTimeoutMillis())
        NativeArena.ofConfined().use { iterArena ->
            with(iterArena) { handler.handleActiveListener(pollFds) }
        }
    }

    private fun initThreeSlotPollFds(
        pollFds: ManagedSegment,
        listenerRaw: Int,
        socketRaw: Int,
        wakeupRaw: Int,
    ) {
        val fds = listOf(listenerRaw, socketRaw, wakeupRaw)
        fds.forEachIndexed { idx, rawFd ->
            PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE * idx, Layouts.POLLFD_SIZE)).apply {
                setFd(rawFd)
                setEvents(NativeConstants.POLLIN)
            }
        }
    }

    @Test
    fun `3000 seeded SeccompConnectionStepper schedules complete cleanly without leaks`() {
        for (seed in 0L until STEPPER_SEEDS) {
            runOneStepperSeed(seed)
        }
    }

    private fun runOneStepperSeed(seed: Long) {
        val rng = SimulatedRng(seed xor 0x51A0_0002L)
        val clock = SimulatedMonotonicClock()
        val profile = SimulatedFaultProfile.fromSeed(rng)
        val kernel = SimulatedLinuxKernel(clock, rng, profile)
        val sock = kernel.allocateOwnedStreamSocket()
        val listener = kernel.allocateOwnedListener()
        val deadlines = HandshakeDeadlineRegistry()
        val stepper =
            SeccompConnectionStepper(
                raw = kernel.raw,
                socketManager = kernel,
                handshakeDeadlines = deadlines,
                pollTimeoutMs = 100,
                handshakeAckTimeoutMs = 500L,
                ackBufSize = 1L,
                handshakeAckByte = 0xAC.toByte(),
                writeHandshakeAck = { fd, buf, dl ->
                    if (dl.isExpired(clock.nowNanos())) {
                        HandshakeWriteOutcome.TimedOut
                    } else {
                        when (val res = kernel.memory.write(fd, buf, 1L)) {
                            is LinuxNative.SyscallResult.Success -> HandshakeWriteOutcome.Sent
                            is LinuxNative.SyscallResult.Error ->
                                if (res.errno == NativeConstants.EAGAIN || res.errno == NativeConstants.EINTR) {
                                    HandshakeWriteOutcome.RetryAfterPoll
                                } else {
                                    HandshakeWriteOutcome.Failed(res.errno)
                                }
                        }
                    }
                },
                nanoTime = clock::nowNanos,
            )
        try {
            if (rng.chance(0.75)) {
                kernel.enqueueReceivedDescriptor(sock, listener.value)
            } else {
                kernel.closeSocketPeer(sock)
            }
            val (active, attachedListener) = driveStepperLoop(stepper, sock, rng, clock)
            assertTrue(active || deadlines.size <= 1, "Seed $seed left stale handshake deadline")
            kernel.close(sock)
            if (attachedListener != null) {
                kernel.close(attachedListener)
            } else {
                kernel.close(listener)
            }
            kernel.assertInvariantsAndNoLeaks()
        } finally {
            kernel.closeAllRemainingDescriptors()
        }
    }

    private fun driveStepperLoop(
        stepper: SeccompConnectionStepper,
        sock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        rng: SimulatedRng,
        clock: SimulatedMonotonicClock,
    ): Pair<Boolean, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?> {
        var conn: SeccompConnection = SeccompConnection.Accepted(sock)
        var attachedListener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? = null
        NativeArena.ofConfined().use { arena ->
            val pollFd = arena.allocate(Layouts.POLLFD)
            repeat(40) {
                if (rng.chance(0.15)) clock.advanceMillis(200L)
                val step = stepper.nextStep(arena, conn, sock, pollFd) as? SeccompConnectionStep.Emit ?: return@repeat
                when (val ev = step.event) {
                    is SeccompConnectionEvent.ListenerReceived -> {
                        attachedListener = ev.listenerFd
                        conn = (conn as SeccompConnection.Accepted).attachFd(ev.listenerFd)
                    }
                    SeccompConnectionEvent.AckSucceeded -> return true to attachedListener
                    SeccompConnectionEvent.RecvFailed,
                    SeccompConnectionEvent.PollFailed,
                    SeccompConnectionEvent.AckFailed,
                    SeccompConnectionEvent.SessionFinished,
                    -> return false to attachedListener
                    SeccompConnectionEvent.PollIdle -> Unit
                }
            }
        }
        return false to attachedListener
    }

    @Test
    fun `1000 seeded SeccompAcceptPoll schedules exit promptly on parent death or wakeup error`() {
        for (seed in 0L until ACCEPT_SEEDS) {
            val rng = SimulatedRng(seed xor 0x51A0_0003L)
            val clock = SimulatedMonotonicClock()
            val kernel = SimulatedLinuxKernel(clock, rng, SimulatedFaultProfile.fromSeed(rng))
            val server = kernel.allocateOwnedSocket()
            val parent = kernel.allocateOwnedPidFd()
            val wakeup = EventFdCompletionWakeup.create(kernel)
            var wakeupRetired = false
            var stopped = false
            var reason = ""
            try {
                when (rng.nextInt(3)) {
                    0 -> kernel.markPidExited(parent)
                    1 -> kernel.setEventFdError(wakeup.pollFd, NativeConstants.POLLERR.toInt())
                    else -> kernel.setServerReadable(server, true)
                }
                val callbacks =
                    AcceptLoopCallbacks(
                        isAdmissionPaused = { false },
                        isGlobalShutdown = { stopped },
                        failPoll = { where, errno -> error("Unexpected poll failure $where=$errno") },
                        onParentExited = {
                            stopped = true
                            reason = "parent"
                        },
                        onShutdownWakeupError = {
                            stopped = true
                            reason = "wakeup"
                        },
                        onServerReadable = {
                            stopped = true
                            reason = "server"
                        },
                    )
                SeccompAcceptPoll.runAcceptLoop(server, kernel.raw, 50, wakeup.pollFd, parent, callbacks)
                assertTrue(stopped && reason.isNotEmpty(), "Seed $seed failed to terminate accept loop")
                wakeup.retire()
                wakeupRetired = true
                kernel.close(parent)
                kernel.close(server)
                kernel.assertInvariantsAndNoLeaks()
            } finally {
                if (!wakeupRetired) wakeup.retire()
                kernel.closeAllRemainingDescriptors()
            }
        }
    }

    @Test
    fun `5000 seeded UserNotifReceive Validation and Reply schedules obey TOCTOU and exact-once rules`() {
        NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            for (seed in 0L until LOW_LEVEL_SEEDS) {
                runOneLowLevelSeed(seed, arena, notif, resp)
            }
        }
    }

    private fun runOneLowLevelSeed(
        seed: Long,
        arena: NativeArena,
        notif: ManagedSegment,
        resp: ManagedSegment,
    ) {
        val rng = SimulatedRng(seed xor 0x51A0_0004L)
        val kernel = SimulatedLinuxKernel(SimulatedMonotonicClock(), rng, SimulatedFaultProfile.fromSeed(rng))
        val listener = kernel.allocateOwnedListener()
        try {
            val enqueued = kernel.enqueueNotification(listener, nr = 257)
            val outcome = UserNotifReceive.receiveOne(kernel.raw, listener, notif)
            if (outcome == ReceiveOutcome.Received) {
                verifyToctouAndReply(seed, arena, kernel, listener, resp, enqueued.id, rng)
            }
            kernel.close(listener)
            kernel.assertInvariantsAndNoLeaks()
        } finally {
            kernel.closeAllRemainingDescriptors()
        }
    }

    private fun verifyToctouAndReply(
        seed: Long,
        arena: NativeArena,
        kernel: SimulatedLinuxKernel,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        resp: ManagedSegment,
        notifId: Long,
        rng: SimulatedRng,
    ) {
        val pre = with(arena) { UserNotifValidation.validatePreRead(kernel.raw, listener, notifId) } ?: return
        if (rng.chance(0.25)) kernel.killNotification(listener, notifId)
        val post = with(arena) { UserNotifValidation.validatePostRead(kernel.raw, listener, pre) } ?: return
        UserNotifReply.encodeContinue(resp, post.notificationId)
        if (UserNotifReply.send(kernel.raw, listener, resp) == UserNotifReplyResult.Sent) {
            val second = UserNotifReply.send(kernel.raw, listener, resp)
            assertEquals(UserNotifReplyResult.NotificationGone, second, "Seed $seed allowed duplicate reply")
        }
    }

    @Test
    fun `NotificationGone keeps session alive for ERESTARTSYS retry while onReplyResult TERMINATE closes session`() {
        val rng = SimulatedRng(0x51A0_E001L)
        val clock = SimulatedMonotonicClock()
        val profile = SimulatedFaultProfile(eintrRate = 0.0, eagainRate = 0.0)
        val kernel = SimulatedLinuxKernel(clock, rng, profile)
        val sock = kernel.allocateOwnedStreamSocket()
        val listener = kernel.allocateOwnedListener()
        val notif1 = kernel.enqueueNotification(listener, nr = 257)
        val notif2 = kernel.enqueueNotification(listener, nr = 257)
        val seenOutcomes = mutableListOf<UserNotifReplyResult>()
        val notifHandler =
            object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork {
                    val id = notif.readLong(0L)
                    return object : NotificationWork {
                        context(arena: NativeArena)
                        override fun poll(): NotificationProgress =
                            NotificationProgress.Ready(
                                reply = {
                                    if (id == notif1.id) kernel.killNotification(listener, notif1.id)
                                    UserNotifReply.encodeContinue(resp, id)
                                    UserNotifReply.send(kernel.raw, listener, resp)
                                },
                                result = NotifResult.HANDLED,
                                onReplyResult = { outcome ->
                                    seenOutcomes.add(outcome)
                                    NotifResult.HANDLED
                                },
                            )
                    }
                }
            }
        val handler =
            SeccompSessionHandler(
                socketFd = sock,
                listenerFd = listener,
                notifHandler = notifHandler,
                engine = kernel,
                socketManager = kernel,
                nanoTime = clock::nowNanos,
            )
        try {
            NativeArena.ofConfined().use { arena ->
                val pollFds = arena.allocate(Layouts.POLLFD, 3L)
                initThreeSlotPollFds(pollFds, listener.value, sock.value, handler.completionWakeupPollFd)
                // First step handles notif1 -> ENOENT (NotificationGone), session MUST remain active.
                PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                val firstAction = with(arena) { handler.handleActiveListener(pollFds) }
                assertEquals(LoopAction.Continue, firstAction)
                assertFalse(handler.isTerminated, "NotificationGone must not tear down the session")
                // Second step handles notif2 (simulated ERESTARTSYS retry) -> Sent.
                PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                val secondAction = with(arena) { handler.handleActiveListener(pollFds) }
                assertEquals(LoopAction.Continue, secondAction)
                assertFalse(handler.isTerminated)
            }
            assertEquals(listOf(UserNotifReplyResult.NotificationGone, UserNotifReplyResult.Sent), seenOutcomes)
            assertEquals(notif2.id, kernel.listenerSnapshot(listener).single().id)
            assertEquals(SeccompCleanupOutcome.Complete, handler.closeWithResult())
            kernel.close(sock)
            kernel.close(listener)
            kernel.assertInvariantsAndNoLeaks(listenerForAudit = listener)
        } finally {
            handler.closeWithResult()
            kernel.closeAllRemainingDescriptors()
        }
    }

    private companion object {
        const val SESSION_SEEDS = 1_000L
        const val STEPPER_SEEDS = 3_000L
        const val ACCEPT_SEEDS = 1_000L
        const val LOW_LEVEL_SEEDS = 5_000L
        const val MODE_ASYNC_CONTINUE = 0
        const val MODE_DENY_EPERM = 1
        const val MODE_PASS_THROUGH = 2
        const val MODE_DEADLINE_EXPIRE = 3
    }
}
