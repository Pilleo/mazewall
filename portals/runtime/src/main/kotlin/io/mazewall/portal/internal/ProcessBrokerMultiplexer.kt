package io.mazewall.portal.internal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalInvocationTiming
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalWorkerCrashReport
import io.mazewall.portal.SlotRetirementReason
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalGrantTransfer
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.PortalReadTimeoutException
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import java.time.Duration
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal class MultiplexedPool(
    private val maxConcurrencyPerWorker: Int,
    private val idle: ArrayBlockingQueue<WorkerSlot>,
    private val trackedSlots: MutableSet<WorkerSlot>,
    private val rejectFailedAdmission: () -> Unit,
    private val isPoolDepletedInCooldown: (Deadline) -> Boolean,
    private val scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
    private val captureCrashReportNow: (WorkerSlot) -> Unit,
) {
    private sealed interface SlotEntry {
        data class Active(
            val mux: SlotMultiplexer,
        ) : SlotEntry

        data object Retiring : SlotEntry
    }

    private val lock = ReentrantLock()
    private val available = lock.newCondition()
    private var signalVersion = 0L
    private val cursor = AtomicInteger(0)
    private val slots = ConcurrentHashMap<WorkerSlot, SlotEntry>()

    @Volatile private var stopped = false

    fun register(slot: WorkerSlot) {
        getOrCreate(slot)?.start()
        signalAvailable()
    }

    fun signalAvailable() {
        lock.withLock {
            signalVersion++
            available.signalAll()
        }
    }

    fun checkout(deadline: Deadline): SlotCheckout {
        try {
            while (true) {
                ensureCheckoutOpen(deadline)
                val observedVersion = lock.withLock { signalVersion }
                tryCheckoutAnySlot()?.let { return it }
                awaitNextSlotOrThrow(deadline, observedVersion)
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw PortalCallException(
                "interrupted while waiting for a multiplexed portal worker slot",
                PortalInvocationEvidence.NOT_STARTED,
                interrupted,
            )
        }
    }

    fun stopAll() {
        val active = lock.withLock {
            stopped = true
            signalVersion++
            available.signalAll()
            slots.values
                .filterIsInstance<SlotEntry.Active>()
                .map { it.mux }
                .also { slots.clear() }
        }
        active.forEach(SlotMultiplexer::stopForDestroy)
    }

    private fun ensureCheckoutOpen(deadline: Deadline) {
        rejectFailedAdmission()
        if (stopped) {
            throw PortalCallException("portal channel is closed", PortalInvocationEvidence.NOT_STARTED)
        }
        if (isPoolDepletedInCooldown(deadline)) {
            throw PortalCallException("Portal worker restart budget cooldown active", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    private fun tryCheckoutAnySlot(): SlotCheckout? {
        val snapshot = idle.toList()
        if (snapshot.isEmpty()) return null
        val start = Math.floorMod(cursor.getAndIncrement(), snapshot.size)
        for (offset in snapshot.indices) {
            val slot = snapshot[(start + offset) % snapshot.size]
            val mux = getOrCreate(slot) ?: continue
            mux.start()
            val permit = mux.tryAcquirePermit()
            if (permit != null) return SlotCheckout(slot, mux, permit)
        }
        return null
    }

    private fun awaitNextSlotOrThrow(
        deadline: Deadline,
        observedVersion: Long,
    ) {
        val remainingNanos = deadline.remainingNanos()
        if (remainingNanos <= 0L) {
            throw io.mazewall.portal.PortalTimeoutException(
                "timed out waiting for a multiplexed portal worker slot",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        lock.withLock {
            if (!stopped && signalVersion == observedVersion) {
                val _ = available.awaitNanos(minOf(remainingNanos, TimeUnit.MILLISECONDS.toNanos(BROKER_POLL_SLICE_MS.toLong())))
            }
        }
    }

    private fun getOrCreate(slot: WorkerSlot): SlotMultiplexer? {
        if (!isSlotEligible(slot)) return null
        val existing = slots[slot]
        if (existing != null) {
            return (existing as? SlotEntry.Active)?.mux?.takeIf { it.isUsable }
        }
        return lock.withLock { createSlotMultiplexerLocked(slot) }
    }

    private fun createSlotMultiplexerLocked(slot: WorkerSlot): SlotMultiplexer? {
        if (!isSlotEligible(slot) || slot !in trackedSlots) return null
        val entry = slots.computeIfAbsent(slot) {
            SlotEntry.Active(
                SlotMultiplexer(
                    slot = slot,
                    maxConcurrency = maxConcurrencyPerWorker,
                    onAvailable = ::signalAvailable,
                    onTerminalFailure = ::retireFailedSlot,
                ),
            )
        }
        return (entry as? SlotEntry.Active)?.mux?.takeIf { it.isUsable }
    }

    private fun isSlotEligible(slot: WorkerSlot): Boolean = !stopped && slots[slot] !== SlotEntry.Retiring && slot.process.isAlive && !slot.channel.isClosedForIo()

    private fun retireFailedSlot(
        dead: WorkerSlot,
        reason: RecycleReason,
        cause: Throwable,
    ) {
        val previous = slots.put(dead, SlotEntry.Retiring)
        if (previous === SlotEntry.Retiring) return
        slots.entries.removeIf { (slot, entry) -> entry === SlotEntry.Retiring && slot.fullyRetired }
        idle.remove(dead)
        trackedSlots.remove(dead)
        val retireError = retireChannelPreservingCause(dead, cause)
        try {
            recordFailureAndScheduleRecycle(dead, reason, cause)
        } finally {
            signalAvailable()
        }
        retireError?.let { throw it }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Close channel before scheduling recycle while preserving primary cause or fatal Error.
    @Suppress("TooGenericExceptionCaught")
    private fun retireChannelPreservingCause(
        dead: WorkerSlot,
        cause: Throwable,
    ): Error? =
        try {
            dead.channel.retire()
            null
        } catch (cleanup: Exception) {
            if (cleanup !== cause) cause.addSuppressed(cleanup)
            null
        }

    private fun recordFailureAndScheduleRecycle(
        dead: WorkerSlot,
        reason: RecycleReason,
        cause: Throwable,
    ) {
        if (reason == RecycleReason.WORKER_FAILURE) {
            if (dead.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION) {
                recordWorkerFailureMetadata(dead, cause)
            }
            captureCrashAndScheduleRecycle(dead, reason, cause, captureCrashReportNow, scheduleRecycle)
        } else {
            if (dead.crash.retirementReason != SlotRetirementReason.WORKER_FAILURE &&
                dead.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION
            ) {
                dead.crash.retirementReason = SlotRetirementReason.CALLER_TIMEOUT
            }
            scheduleRecycle(dead, reason)
        }
    }

    companion object {
        fun createOrNull(
            maxConcurrencyPerWorker: Int,
            registries: BrokerRegistries,
            workerOwnership: WorkerOwnership,
            slotDestroyer: SlotDestroyer,
            rejectFailedAdmission: () -> Unit,
        ): MultiplexedPool? =
            if (maxConcurrencyPerWorker > 1) {
                MultiplexedPool(
                    maxConcurrencyPerWorker = maxConcurrencyPerWorker,
                    idle = registries.idle,
                    trackedSlots = registries.trackedSlots,
                    rejectFailedAdmission = rejectFailedAdmission,
                    isPoolDepletedInCooldown = workerOwnership::isPoolDepletedInCooldown,
                    scheduleRecycle = workerOwnership::scheduleRecycle,
                    captureCrashReportNow = { slot -> slotDestroyer.captureCrashReport(slot) },
                )
            } else {
                null
            }
    }
}

internal fun newBrokerCallContext(
    broker: io.mazewall.portal.ProcessBroker,
    policy: PortalBrokerPolicy,
    nextId: AtomicInteger,
    checkoutWorker: (Deadline) -> WorkerSlot,
    ownership: WorkerOwnership,
    destroyer: SlotDestroyer,
    multiplexedPool: MultiplexedPool?,
    recordTiming: (PortalInvocationTiming) -> Unit,
): BrokerCallContext =
    BrokerCallContext(
        broker = broker,
        policy = policy,
        nextId = nextId,
        checkoutWorker = checkoutWorker,
        returnToPoolOrDestroy = ownership::returnToPoolOrDestroy,
        scheduleRecycle = ownership::scheduleRecycle,
        destroySlotNow = { slot -> destroyer.destroySlot(slot) },
        captureCrashReportNow = { slot -> destroyer.captureCrashReport(slot) },
        recordTiming = recordTiming,
        multiplexedPool = multiplexedPool,
    )

internal class SlotCheckout(
    val slot: WorkerSlot,
    val multiplexer: SlotMultiplexer,
    val permit: SlotMultiplexer.Permit,
)

internal class SlotMultiplexer(
    private val slot: WorkerSlot,
    maxConcurrency: Int,
    private val onAvailable: () -> Unit,
    private val onTerminalFailure: (WorkerSlot, RecycleReason, Throwable) -> Unit,
) {
    private val permits = Semaphore(maxConcurrency, true)
    private val inFlight = ConcurrentHashMap<Int, InFlightCall>()
    private val started = AtomicBoolean(false)
    private val failed = AtomicBoolean(false)
    private val stopped = AtomicBoolean(false)

    val isUsable: Boolean
        get() = !failed.get() && !stopped.get() && !slot.channel.isClosedForIo()

    class Permit internal constructor(
        private val permits: Semaphore,
        private val onAvailable: () -> Unit,
    ) {
        private val released = AtomicBoolean(false)

        fun release() {
            if (released.compareAndSet(false, true)) {
                permits.release()
                onAvailable()
            }
        }
    }

    fun start() {
        if (!started.compareAndSet(false, true)) return
        val _ = Thread
            .ofVirtual()
            .name("portal-mux-reader-", 0)
            .inheritInheritableThreadLocals(false)
            .start(::readLoop)
    }

    fun tryAcquirePermit(): Permit? {
        val acquired = isUsable && permits.tryAcquire()
        if (!acquired) return null
        return if (isUsable) {
            Permit(permits, onAvailable)
        } else {
            permits.release()
            null
        }
    }

    fun registerCall(call: InFlightCall) {
        if (!isUsable) {
            throw PortalCallException("portal worker slot is retiring", PortalInvocationEvidence.NOT_STARTED)
        }
        check(inFlight.putIfAbsent(call.request.requestId, call) == null) {
            "duplicate in-flight portal requestId=${call.request.requestId}"
        }
        if (!isUsable) {
            val _ = inFlight.remove(call.request.requestId, call)
            throw PortalCallException("portal worker slot is retiring", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    fun unregisterCall(
        requestId: Int,
        call: InFlightCall,
    ) {
        val _ = inFlight.remove(requestId, call)
    }

    fun fail(cause: Throwable) {
        if (!failed.compareAndSet(false, true)) return
        val reason = recycleReasonFor(slot.process.isAlive, cause)
        try {
            onTerminalFailure(slot, reason, cause)
        } finally {
            drainInFlight(cause)
        }
    }

    fun stopForDestroy() {
        stopped.set(true)
        failed.set(true)
        drainInFlight(PortalCallException("portal channel is closed", PortalInvocationEvidence.UNKNOWN_COMPLETION))
    }

    private fun drainInFlight(cause: Throwable) {
        val crash = slot.crash.report.get()
        val iterator = inFlight.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            val call = entry.value
            if (inFlight.remove(entry.key, call)) {
                call.abort(cause, crash)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Any terminal reader Throwable must fail all in-flight calls with UNKNOWN_COMPLETION and schedule slot recycle.
    @Suppress("TooGenericExceptionCaught")
    private fun readLoop() {
        try {
            var keepReading = true
            while (keepReading && !stopped.get() && !failed.get()) {
                keepReading = readSingleReply()
            }
        } catch (failure: Error) {
            if (!stopped.get()) fail(failure)
            throw failure
        } catch (failure: Exception) {
            if (!stopped.get()) fail(failure)
        }
    }

    private fun readSingleReply(): Boolean {
        val readDeadline = nextReadDeadline()
        var matchedCall: InFlightCall? = null
        val reply =
            try {
                slot.channel.receiveReply(readDeadline) { header ->
                    val call = matchReplyHeader(header)
                    matchedCall = call
                    call.acquireReplyLease(header.payloadLen) { slot.channel.isClosedForIo() }
                }
            } catch (_: PortalReadTimeoutException) {
                return true
            } catch (closed: PortalPeerClosedException) {
                if (!stopped.get()) fail(closed)
                return false
            }
        val call =
            matchedCall
                ?: inFlight[reply.requestId]
                ?: throw protocolError("unexpected portal reply for requestId=${reply.requestId}")
        val _ = inFlight.remove(reply.requestId, call)
        call.completeReply(reply)
        return true
    }

    private fun matchReplyHeader(header: PortalFrame.ParsedHeader): InFlightCall {
        val call =
            inFlight[header.requestId]
                ?: throw protocolError("unexpected portal reply for requestId=${header.requestId}")
        val reason =
            when {
                header.kind != PortalKind.Response && header.kind != PortalKind.Error ->
                    "unexpected portal reply kind=${header.kind}"
                header.method != call.request.method ->
                    "portal reply method mismatch for requestId=${header.requestId}"
                else -> null
            }
        if (reason != null) throw protocolError(reason)
        return call
    }

    private fun protocolError(message: String): PortalCallException = PortalCallException(message, PortalInvocationEvidence.UNKNOWN_COMPLETION)

    private fun nextReadDeadline(): Deadline {
        val maxRemaining = inFlight.values.maxOfOrNull { it.deadline.remainingMillis() } ?: 0
        return Deadline.afterMillis(maxOf(maxRemaining.toLong(), IDLE_READ_SLICE_MS))
    }

    private companion object {
        const val IDLE_READ_SLICE_MS = 250L
    }
}

internal class InFlightCall(
    val request: PortalFrame,
    private val replyLease: PortalReplyBudget.ReplyLease?,
    val deadline: Deadline,
) {
    private val future = CompletableFuture<PortalFrame>()
    private val aborted = AtomicBoolean(false)
    private val leaseGate = Any()
    private var callerFinished = false

    fun acquireReplyLease(
        payloadLen: Int,
        channelClosed: () -> Boolean,
    ) {
        val lease = replyLease ?: return
        synchronized(leaseGate) {
            if (callerFinished) {
                throw PortalCallException(
                    "portal call already finished before reply header",
                    PortalInvocationEvidence.UNKNOWN_COMPLETION,
                )
            }
        }
        var acquired = false
        var retiredForFinishedCaller = false
        try {
            lease.acquire(payloadLen) { channelClosed() || aborted.get() }
            acquired = true
        } finally {
            val mustRetire = synchronized(leaseGate) { acquired && callerFinished }
            if (mustRetire) {
                lease.retire()
                retiredForFinishedCaller = true
            }
        }
        if (retiredForFinishedCaller) {
            throw PortalCallException(
                "portal call already finished before reply header",
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
            )
        }
    }

    fun markCallerFinished() {
        aborted.set(true)
        synchronized(leaseGate) {
            callerFinished = true
        }
        replyLease?.wakeWaiters()
    }

    fun completeReply(reply: PortalFrame) {
        val _ = future.complete(reply)
    }

    fun abort(
        cause: Throwable,
        crash: PortalWorkerCrashReport?,
    ) {
        aborted.set(true)
        replyLease?.wakeWaiters()
        val message = cause.message ?: "portal multiplexed RPC failed"
        val failure = PortalCallException(message, PortalInvocationEvidence.UNKNOWN_COMPLETION, cause, crash)
        val _ = future.completeExceptionally(failure)
    }

    fun awaitReply(deadline: Deadline): PortalFrame {
        while (true) {
            val remaining = deadline.remainingMillis()
            if (remaining <= 0L) throw PortalReadTimeoutException()
            try {
                return future.get(minOf(remaining.toLong(), BROKER_POLL_SLICE_MS.toLong()), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                // Re-check shared call deadline.
            } catch (failed: ExecutionException) {
                throw (failed.cause ?: failed)
            }
        }
    }
}

// SUPPRESSION-RATIONALE: [cleanup-boundary] Multiplexed RPC fails its slot on transport/protocol/fatal errors while keeping healthy workers live on host/remote errors.
@OptIn(MazewallExperimental::class)
@Suppress("TooGenericExceptionCaught")
internal fun <T> callMultiplexedFlow(
    context: BrokerCallContext,
    muxPool: MultiplexedPool,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
    dispatch: AuxiliaryDispatch = AuxiliaryDispatch(),
): T {
    PortalGrantTransfer.verify(context.policy.grantIssuer, method, fds)
    val admittedAt = System.nanoTime()
    val checkout = muxPool.checkout(deadline)
    val slot = checkout.slot
    val mux = checkout.multiplexer
    val permit = checkout.permit
    ensureMultiplexedAuditCoverage(context.policy, slot, mux, permit)
    val dispatchedAt = System.nanoTime()
    var healthyOutcome = false
    var callState: PortalBrokerCallState = PortalBrokerCallState.Idle
    val request = PortalFrame(PortalKind.Request, context.nextId.getAndIncrement(), method, PortalPayload.wrapOwned(payload), fds.size + dispatch.totalFds)
    val call = InFlightCall(request, replyLease, deadline)
    val outcome = try {
        val reply = exchangeMultiplexedFrame(context, slot, mux, permit, fds, dispatch, call, deadline) { callState = it }
        evaluateMultiplexedReply(
            slot = slot,
            reply = reply,
            decodeReply = decodeReply,
            replyLease = replyLease,
            dispatch = dispatch,
            onProtocolViolation = { violatedSlot, reason ->
                context.onProtocolViolation(violatedSlot, reason)
                violatedSlot.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
                failMuxSlot(violatedSlot, mux, PortalMalformedPayloadException(reason))
            },
            currentState = { callState },
            onStateChange = { callState = it },
            onHealthyOutcome = { healthyOutcome = true },
        )
    } catch (e: PortalCallException) {
        if (!healthyOutcome && (e.evidence != PortalInvocationEvidence.NOT_STARTED || slot.crash.retirementReason == SlotRetirementReason.PROTOCOL_VIOLATION)) {
            failMuxSlot(slot, mux, e)
            slot.crash.report
                .get()
                ?.let(e::attachWorkerCrash)
        }
        raiseBrokerFailure(e)
    } catch (interrupted: InterruptedException) {
        handleInterruptedCall(
            onCleanup = { if (!healthyOutcome) failMuxSlot(slot, mux, interrupted) },
            interrupted = interrupted,
        )
    } catch (expectedRpcFailure: Exception) {
        val transportFailure = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.TransportFailed)
        check(transportFailure.state == PortalBrokerCallState.Failed)
        if (!healthyOutcome) failMuxSlot(slot, mux, expectedRpcFailure)
        throw PortalCallException("portal RPC failed", PortalInvocationEvidence.UNKNOWN_COMPLETION, expectedRpcFailure, slot.crash.report.get())
    } catch (fatal: Error) {
        retireFatalMuxSlot(healthyOutcome, slot, mux, fatal, context.destroySlotNow)
    } finally {
        call.markCallerFinished()
        permit.release()
        context.recordTiming(
            PortalInvocationTiming(
                queueWait = Duration.ofNanos(dispatchedAt - admittedAt),
                workerExecution = Duration.ofNanos(System.nanoTime() - dispatchedAt),
            ),
        )
    }
    return outcome.valueOrThrow()
}

private fun <T> evaluateMultiplexedReply(
    slot: WorkerSlot,
    reply: PortalFrame,
    decodeReply: (ByteArray) -> T,
    replyLease: PortalReplyBudget.ReplyLease?,
    dispatch: AuxiliaryDispatch,
    onProtocolViolation: (WorkerSlot, String) -> Unit,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
    onHealthyOutcome: () -> Unit,
): BrokerCallOutcome<T> {
    val transition = PortalBrokerCallMachine.evaluate(currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
    onStateChange(transition.state)
    return dispatchBrokerCallEffect(
        transition.effect,
        onValidatePayload = { payloadBytes ->
            validateCheckedOutReply(
                payloadBytes = payloadBytes,
                decodeReply = decodeReply,
                replyLease = replyLease,
                currentState = currentState,
                onStateChange = onStateChange,
                releaseWorker = onHealthyOutcome,
                slot = slot,
                onProtocolViolation = onProtocolViolation,
            )
        },
        onRemoteError = { failure ->
            dispatch.beforeReleaseOnRemoteError?.invoke()
            onHealthyOutcome()
            throw PortalRemoteCallException(failure.type, failure.message, failure.stackSummary, failure.declaredIndex)
        },
    )
}

private fun failMuxSlot(
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    cause: Throwable,
) {
    PortalInvocationRetirement.retain(slot.retired, cause)
    mux.fail(cause)
}

@OptIn(MazewallExperimental::class)
private fun exchangeMultiplexedFrame(
    context: BrokerCallContext,
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    permit: SlotMultiplexer.Permit,
    fds: List<Capability.ReadFd>,
    dispatch: AuxiliaryDispatch,
    call: InFlightCall,
    deadline: Deadline,
    onStateChange: (PortalBrokerCallState) -> Unit,
): PortalFrame {
    try {
        mux.registerCall(call)
    } catch (notRegistered: PortalCallException) {
        call.markCallerFinished()
        permit.release()
        throw notRegistered
    }
    var replyReceived = false
    try {
        PortalInvocationRetirement.dispatched(context.broker)
        onStateChange(PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(call.request)).state)
        dispatch.bindAbort?.invoke(slot.channel::abortForProtocolFailure)
        slot.channel.sendFrameWithAuxiliary(call.request, fds, dispatch.blobs, deadline, dispatch.fds)
        dispatch.onDispatched?.invoke()
        return call.awaitReply(deadline).also { replyReceived = true }
    } finally {
        mux.unregisterCall(call.request.requestId, call)
        if (!replyReceived) call.markCallerFinished()
        if (!dispatch.holdPermitThroughReplyValidation) {
            permit.release()
        }
    }
}

private fun ensureMultiplexedAuditCoverage(
    policy: PortalBrokerPolicy,
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    permit: SlotMultiplexer.Permit,
) {
    try {
        policy.audit?.requireCoverage(slot.direct?.audit?.workerInstanceId)
    } catch (unavailable: PortalCallException) {
        permit.release()
        if (!slot.process.isAlive) mux.fail(unavailable)
        raiseBrokerFailure(unavailable)
    }
}

private fun retireFatalMuxSlot(
    healthyOutcome: Boolean,
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    fatal: Error,
    destroySlotNow: (WorkerSlot) -> Boolean,
): Nothing {
    if (healthyOutcome) raiseBrokerFailure(fatal)
    if (slot.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION) {
        slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
    }
    if (slot.crash.failureReason == null) {
        slot.crash.failureReason = (fatal.message ?: fatal.javaClass.simpleName).take(MAX_CRASH_REASON_CHARS)
    }
    PortalInvocationRetirement.retain(slot.retired, fatal)
    val retirement = ResourceRetirement()
    retirement.record(fatal)
    retirement.attempt { val _ = destroySlotNow(slot) }
    retirement.attempt { mux.fail(fatal) }
    retirement.finish()
    raiseBrokerFailure(fatal)
}
