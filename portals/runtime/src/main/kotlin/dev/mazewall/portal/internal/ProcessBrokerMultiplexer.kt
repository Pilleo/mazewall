// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalInvocationTiming
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import java.time.Duration
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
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
    private val onProtocolViolation: (WorkerSlot, String) -> Unit = ::markSlotProtocolViolation,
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

    fun checkoutPinned(
        targetEpoch: Int,
        expectedTenant: String?,
        isolationGroup: String,
        hooks: BrokerHandleCallHooks,
        deadline: Deadline,
    ): SlotCheckout {
        try {
            while (true) {
                ensureNotStopped()
                if (deadline.remainingNanos() <= 0L) {
                    throw PortalTimeoutException(
                        "timed out waiting for pinned multiplexed portal worker epoch $targetEpoch",
                        PortalInvocationEvidence.NOT_STARTED,
                    )
                }
                val observedVersion = lock.withLock { signalVersion }
                val slot = resolveLivePinnedSlot(targetEpoch, expectedTenant, isolationGroup, hooks)
                val mux = getOrCreate(slot) ?: failPinnedStateLost(isolationGroup, targetEpoch)
                mux.start()
                val permit = mux.tryAcquirePermit()
                if (permit != null) return SlotCheckout(slot, mux, permit)
                awaitNextSlotOrThrow(deadline, observedVersion)
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw PortalCallException(
                "interrupted while waiting for pinned multiplexed portal worker epoch $targetEpoch",
                PortalInvocationEvidence.NOT_STARTED,
                interrupted,
            )
        }
    }

    private fun ensureNotStopped() {
        rejectFailedAdmission()
        if (stopped) {
            throw PortalCallException("portal channel is closed", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    private fun resolveLivePinnedSlot(
        targetEpoch: Int,
        expectedTenant: String?,
        isolationGroup: String,
        hooks: BrokerHandleCallHooks,
    ): WorkerSlot {
        if (!hooks.isEpochLive(targetEpoch)) {
            failPinnedStateLost(isolationGroup, targetEpoch)
        }
        val slot = hooks.lookupPinnedSlot(targetEpoch) ?: failPinnedStateLost(isolationGroup, targetEpoch)
        if (!isSlotEligible(slot)) {
            if (!slot.process.isAlive || slot.channel.isClosedForIo()) {
                retireFailedSlot(slot, RecycleReason.WORKER_FAILURE, PortalPeerClosedException())
            }
            failPinnedStateLost(isolationGroup, targetEpoch)
        }
        if (hooks.isTenantLeasePolicy && expectedTenant != null && hooks.tenantOfSlot(slot) != expectedTenant) {
            throw PortalCallException("portal handle tenant mismatch", PortalInvocationEvidence.NOT_STARTED)
        }
        return slot
    }

    private fun failPinnedStateLost(
        isolationGroup: String,
        targetEpoch: Int,
    ): Nothing =
        throw PortalStateLostException(
            group = isolationGroup,
            reason = "portal worker epoch $targetEpoch is no longer live",
            workerEpoch = targetEpoch,
            cause = null,
        )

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
            throw PortalCallException("Portal worker restart budget cooldown active", PortalInvocationEvidence.NOT_STARTED).also {
                it.retryableNotStarted = true
            }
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
            throw dev.mazewall.portal.PortalTimeoutException(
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
                    onProtocolViolation = onProtocolViolation,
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
            onProtocolViolation: (WorkerSlot, String) -> Unit = ::markSlotProtocolViolation,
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
                    onProtocolViolation = onProtocolViolation,
                )
            } else {
                null
            }
    }
}

internal fun newBrokerCallContext(
    broker: dev.mazewall.portal.ProcessBroker,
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
    private val onProtocolViolation: (WorkerSlot, String) -> Unit = ::markSlotProtocolViolation,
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
            throw PortalCallException("portal worker slot is retiring", PortalInvocationEvidence.NOT_STARTED).also {
                it.retryableNotStarted = true
            }
        }
        check(inFlight.putIfAbsent(call.request.requestId, call) == null) {
            "duplicate in-flight portal requestId=${call.request.requestId}"
        }
        if (!isUsable) {
            val _ = inFlight.remove(call.request.requestId, call)
            throw PortalCallException("portal worker slot is retiring", PortalInvocationEvidence.NOT_STARTED).also {
                it.retryableNotStarted = true
            }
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
        if (cause is PortalMalformedPayloadException && slot.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION) {
            onProtocolViolation(slot, cause.message ?: "multiplexed portal protocol violation")
        }
        val reason =
            if (slot.crash.retirementReason == SlotRetirementReason.PROTOCOL_VIOLATION) {
                RecycleReason.WORKER_FAILURE
            } else {
                recycleReasonFor(slot.process.isAlive, cause)
            }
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

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Release any pending callback reservation if frame body read fails after header reservation.
    @Suppress("TooGenericExceptionCaught")
    private fun readSingleReply(): Boolean {
        val readDeadline = nextReadDeadline()
        var matchedCall: InFlightCall? = null
        var hopReservation: PortalReplyBudget.Reservation? = null
        val frame =
            try {
                slot.channel.receiveReplyOrCallbackYield(readDeadline) { header ->
                    val call = matchIncomingHeader(header)
                    matchedCall = call
                    hopReservation = reserveForIncomingHeader(call, header)
                }
            } catch (_: PortalReadTimeoutException) {
                hopReservation?.retire()
                return true
            } catch (closed: PortalPeerClosedException) {
                hopReservation?.retire()
                if (!stopped.get()) fail(closed)
                return false
            } catch (failure: Throwable) {
                hopReservation?.retire()
                throw failure
            }
        val call =
            matchedCall
                ?: inFlight[frame.requestId]
                ?: run {
                    hopReservation?.retire()
                    throw PortalMalformedPayloadException("unexpected portal reply for requestId=${frame.requestId}")
                }
        if (frame.kind == PortalKind.CallbackYield) {
            call.deliverCallback(frame, hopReservation)
        } else {
            hopReservation?.retire()
            val _ = inFlight.remove(frame.requestId, call)
            call.completeReply(frame)
        }
        return true
    }

    private fun matchIncomingHeader(header: PortalFrame.ParsedHeader): InFlightCall {
        val call =
            inFlight[header.requestId]
                ?: throw PortalMalformedPayloadException("unexpected portal reply for requestId=${header.requestId}")
        val mismatch =
            when {
                header.method != call.request.method -> "portal reply method mismatch for requestId=${header.requestId}"
                header.fdCount != 0 -> "worker→broker FDs are forbidden"
                else -> null
            }
        if (mismatch != null) throw PortalMalformedPayloadException(mismatch)
        return call
    }

    private fun reserveForIncomingHeader(
        call: InFlightCall,
        header: PortalFrame.ParsedHeader,
    ): PortalReplyBudget.Reservation? =
        when (header.kind) {
            PortalKind.CallbackYield ->
                call.validateAndAcquireCallbackReservation(header.payloadLen) { slot.channel.isClosedForIo() }
            PortalKind.Response -> {
                val phase = call.currentPhase()
                if (phase == MuxCallbackPhase.AWAITING_ABORT_ACK) {
                    throw PortalMalformedPayloadException("forged response after host callback abort")
                }
                if (phase == MuxCallbackPhase.SERVICING_CALLBACK) {
                    throw PortalMalformedPayloadException("unexpected Response while servicing callback")
                }
                call.acquireReplyLease(header.payloadLen) { slot.channel.isClosedForIo() }
                null
            }
            PortalKind.Error -> {
                if (call.currentPhase() == MuxCallbackPhase.SERVICING_CALLBACK) {
                    throw PortalMalformedPayloadException("unexpected Error while servicing callback")
                }
                if (header.payloadLen > MAX_CALLBACK_ERROR_PAYLOAD_BYTES) {
                    throw PortalMalformedPayloadException("portal error payload exceeds maximum encoded size: ${header.payloadLen}")
                }
                null
            }
            PortalKind.Request,
            PortalKind.CallbackReply,
            -> throw PortalMalformedPayloadException("unexpected portal reply kind=${header.kind}")
        }

    private fun nextReadDeadline(): Deadline {
        val maxRemaining = inFlight.values.maxOfOrNull { it.deadline.remainingMillis() } ?: 0
        return Deadline.afterMillis(maxOf(maxRemaining.toLong(), IDLE_READ_SLICE_MS))
    }

    private companion object {
        const val IDLE_READ_SLICE_MS = 250L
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
    decodeReply: (WorkerSlot, ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
    dispatch: AuxiliaryDispatch = AuxiliaryDispatch(),
    callbackSpec: PortalCallbackSpec? = null,
): T {
    val slotTarget = dispatch.slotTarget
    verifyMuxGrantsIfNeeded(context, method, fds, slotTarget)
    val admittedAt = System.nanoTime()
    val checkout = checkoutMultiplexedSlot(context, muxPool, slotTarget, deadline)
    val slot = checkout.slot
    val mux = checkout.multiplexer
    val permit = checkout.permit
    ensureMultiplexedAuditCoverage(context.policy, slot, mux, permit)
    val dispatchedAt = System.nanoTime()
    var healthyOutcome = false
    var callState: PortalBrokerCallState = PortalBrokerCallState.Idle
    val maxCallbackHops = if (callbackSpec != null) context.callbackBounds.maxCallbacksPerCall else 0
    val request = PortalFrame(PortalKind.Request, context.nextId.getAndIncrement(), method, PortalPayload.wrapOwned(payload), fds.size + dispatch.totalFds)
    val call =
        InFlightCall(
            request = request,
            replyLease = replyLease,
            deadline = deadline,
            callbackSpec = callbackSpec,
            callbackBounds = context.callbackBounds,
            replyBudget = context.policy.replyBytes,
        )
    val outcome = try {
        dispatchMultiplexedRequest(context, slot, mux, permit, fds, dispatch, call, maxCallbackHops, deadline) { callState = it }
        runMultiplexedCallbackExchange(
            MuxCallbackLoopSpec(
                context = context,
                slot = slot,
                mux = mux,
                call = call,
                dispatch = dispatch,
                decodeReply = { bytes -> decodeReply(slot, bytes) },
                replyLease = replyLease,
                deadline = deadline,
                currentState = { callState },
                onStateChange = { callState = it },
                onHealthyOutcome = { healthyOutcome = true },
            ),
        )
    } catch (e: PortalCallException) {
        handleMuxCallException(healthyOutcome, slot, mux, e)
    } catch (interrupted: InterruptedException) {
        handleInterruptedCall(
            onCleanup = { if (!healthyOutcome) failMuxSlot(slot, mux, interrupted) },
            interrupted = interrupted,
        )
    } catch (expectedRpcFailure: Exception) {
        if (healthyOutcome) throw expectedRpcFailure
        val transportFailure = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.TransportFailed)
        check(transportFailure.state == PortalBrokerCallState.Failed)
        failMuxSlot(slot, mux, expectedRpcFailure)
        throw buildRpcTransportException(expectedRpcFailure, slot.crash.report.get())
    } catch (fatal: Error) {
        retireFatalMuxSlot(healthyOutcome, slot, mux, fatal, context.destroySlotNow)
    } finally {
        mux.unregisterCall(call.request.requestId, call)
        call.markCallerFinished()
        permit.release()
        context.handleHooks?.onMultiplexedPermitReleased?.invoke(slot)
        context.recordTiming(
            PortalInvocationTiming(
                queueWait = Duration.ofNanos(dispatchedAt - admittedAt),
                workerExecution = Duration.ofNanos(System.nanoTime() - dispatchedAt),
            ),
        )
    }
    return outcome.valueOrThrow()
}

private fun verifyMuxGrantsIfNeeded(
    context: BrokerCallContext,
    method: PortalMethod,
    fds: List<Capability.ReadFd>,
    slotTarget: SlotTarget,
) {
    if ((slotTarget as? SlotTarget.Pinned)?.isHandleRelease != true) {
        PortalGrantTransfer.verify(context.policy.grantIssuer, method, fds)
    }
}

private fun handleMuxCallException(
    healthyOutcome: Boolean,
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    e: PortalCallException,
): Nothing {
    if (!healthyOutcome && (e.evidence != PortalInvocationEvidence.NOT_STARTED || slot.crash.retirementReason == SlotRetirementReason.PROTOCOL_VIOLATION)) {
        failMuxSlot(slot, mux, e)
        slot.crash.report
            .get()
            ?.let(e::attachWorkerCrash)
    }
    raiseBrokerFailure(e)
}

private fun checkoutMultiplexedSlot(
    context: BrokerCallContext,
    muxPool: MultiplexedPool,
    target: SlotTarget,
    deadline: Deadline,
): SlotCheckout =
    when (target) {
        SlotTarget.Any -> muxPool.checkout(deadline)
        is SlotTarget.Pinned -> {
            val hooks =
                context.handleHooks
                    ?: throw PortalStateLostException(
                        group = context.isolationGroup,
                        reason = "pinned portal worker epoch ${target.workerEpoch} is unavailable",
                        workerEpoch = target.workerEpoch,
                        cause = null,
                    )
            muxPool.checkoutPinned(target.workerEpoch, target.expectedTenant, context.isolationGroup, hooks, deadline)
        }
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
private fun dispatchMultiplexedRequest(
    context: BrokerCallContext,
    slot: WorkerSlot,
    mux: SlotMultiplexer,
    permit: SlotMultiplexer.Permit,
    fds: List<Capability.ReadFd>,
    dispatch: AuxiliaryDispatch,
    call: InFlightCall,
    maxCallbackHops: Int,
    deadline: Deadline,
    onStateChange: (PortalBrokerCallState) -> Unit,
) {
    try {
        mux.registerCall(call)
    } catch (notRegistered: PortalCallException) {
        call.markCallerFinished()
        permit.release()
        throw notRegistered
    }
    PortalInvocationRetirement.dispatched(context.broker)
    onStateChange(
        PortalBrokerCallMachine
            .evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(call.request, maxCallbackHops))
            .state,
    )
    dispatch.bindAbort?.invoke(slot.channel::abortForProtocolFailure)
    slot.channel.sendFrameWithAuxiliary(call.request, fds, dispatch.blobs, deadline, dispatch.fds)
    dispatch.onDispatched?.invoke()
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
