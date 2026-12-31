// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.WorkerHandleTable
import java.util.ArrayDeque
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Pending host `CallbackReply` awaited by one multiplexed worker dispatch thread. */
@MazewallInternal
internal class PendingCallbackReply(
    val method: PortalMethod,
) {
    val future: CompletableFuture<PortalFrame> = CompletableFuture()
}

@MazewallInternal
internal sealed interface WorkerDispatchOutcome {
    @MazewallInternal
    class Succeeded(
        val payload: ByteArray,
    ) : WorkerDispatchOutcome

    @MazewallInternal
    data class Failed(
        val cause: Throwable,
    ) : WorkerDispatchOutcome
}

@MazewallInternal
internal object PortalWorkerMuxSupport {
    fun closeWorkerDispatchResources(
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        capabilities: List<Capability.ReadFd>,
    ): Throwable? {
        val retirement = ResourceRetirement()
        retirement.attempt { auxScope.close() }
        if (capabilities.isNotEmpty()) {
            retirement.attempt { Capability.closeAll(capabilities) }
        }
        return retirement.finishFailure()
    }

    fun closeWorkerCapabilitiesOutcome(capabilities: List<Capability.ReadFd>): Throwable? {
        if (capabilities.isEmpty()) return null
        val retirement = ResourceRetirement()
        retirement.attempt { Capability.closeAll(capabilities) }
        return retirement.finishFailure()
    }

    fun raiseWorkerFailure(failure: Throwable): Nothing = throw failure
}

/**
 * Non-blocking bounded on-demand daemon platform-thread dispatcher for multiplexed workers (C-2).
 *
 * Honors `ADR-003` and `CrossModuleSecurityArchitectureTest` (virtual threads are forbidden in
 * `:portals:worker` containment modules) while never pre-allocating idle threads, never exceeding
 * `maxConcurrency` live OS threads (draining queued items in-place on the finishing platform
 * thread), and never blocking the sole socket reader thread on a dispatch permit.
 */
@MazewallInternal
internal class BoundedPlatformDispatcher(
    private val maxConcurrency: Int,
    private val maxQueueDepth: Int = maxConcurrency,
) {
    private class QueuedItem(
        val task: () -> Unit,
        val onCancel: () -> Unit,
    )

    private class DispatcherState {
        var activeCount: Int = 0
        var closed: Boolean = false
        var cancelled: Boolean = false
    }

    private val lock = ReentrantLock()
    private val drained = lock.newCondition()
    private val queue = ArrayDeque<QueuedItem>(maxQueueDepth)
    private val activeThreads = HashSet<Thread>(maxConcurrency)
    private val factory =
        Thread
            .ofPlatform()
            .daemon(true)
            .name("portal-worker-dispatch-", 0)
            .inheritInheritableThreadLocals(false)
            .factory()
    private val state = DispatcherState()

    /**
     * Submits [task] without blocking the caller. Returns `false` if closed or if the bounded
     * queue is full (caller must close capabilities and fail closed; never executes inline).
     */
    fun trySubmit(
        task: () -> Unit,
        onCancel: () -> Unit,
    ): Boolean {
        var startNow: QueuedItem? = null
        val accepted =
            lock.withLock {
                when {
                    state.closed -> false
                    state.activeCount < maxConcurrency -> {
                        state.activeCount++
                        startNow = QueuedItem(task, onCancel)
                        true
                    }
                    queue.size < maxQueueDepth -> {
                        queue.addLast(QueuedItem(task, onCancel))
                        true
                    }
                    else -> false
                }
            }
        startNow?.let(::startPlatformWorker)
        return accepted
    }

    fun shutdownAndAwait(
        forceCancel: Boolean,
        graceMs: Long,
    ) {
        val toCancel = ArrayList<QueuedItem>()
        lock.withLock {
            state.closed = true
            if (forceCancel) {
                state.cancelled = true
                while (queue.isNotEmpty()) {
                    toCancel.add(queue.removeFirst())
                }
                activeThreads.forEach(Thread::interrupt)
            }
        }
        toCancel.forEach { it.onCancel() }
        if (awaitDrained(graceMs)) return
        val remainingCancel = ArrayList<QueuedItem>()
        lock.withLock {
            state.cancelled = true
            while (queue.isNotEmpty()) {
                remainingCancel.add(queue.removeFirst())
            }
            activeThreads.forEach(Thread::interrupt)
        }
        remainingCancel.forEach { it.onCancel() }
        val _ = awaitDrained(graceMs)
    }

    private fun awaitDrained(timeoutMs: Long): Boolean {
        var remainingNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var interrupted = false
        try {
            lock.withLock {
                while ((state.activeCount > 0 || queue.isNotEmpty()) && remainingNanos > 0L) {
                    try {
                        remainingNanos = drained.awaitNanos(remainingNanos)
                    } catch (_: InterruptedException) {
                        interrupted = true
                        state.cancelled = true
                        activeThreads.forEach(Thread::interrupt)
                    }
                }
                return state.activeCount == 0 && queue.isEmpty()
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Any failure launching a platform worker thread must release its active slot and cancel the rejected item.
    @Suppress("TooGenericExceptionCaught")
    private fun startPlatformWorker(initialItem: QueuedItem) {
        val thread =
            try {
                factory.newThread { runWorkerLoop(initialItem) }
            } catch (failure: Throwable) {
                releaseSlotOnStartFailure(initialItem)
                throw failure
            }
        try {
            thread.start()
        } catch (failure: Throwable) {
            releaseSlotOnStartFailure(initialItem)
            throw failure
        }
    }

    private fun runWorkerLoop(initialItem: QueuedItem) {
        val current = Thread.currentThread()
        var cancelledBeforeRun =
            lock.withLock {
                activeThreads.add(current)
                if (state.cancelled) {
                    current.interrupt()
                    true
                } else {
                    false
                }
            }
        var currentItem: QueuedItem? = initialItem
        try {
            while (currentItem != null) {
                if (cancelledBeforeRun || isCancelled()) {
                    currentItem.onCancel()
                } else {
                    currentItem.task()
                }
                currentItem = pollNextOrRetire(current)
                cancelledBeforeRun = false
            }
        } finally {
            retireWorkerIfStillActive(current)
        }
    }

    private fun isCancelled(): Boolean = lock.withLock { state.cancelled }

    private fun pollNextOrRetire(thread: Thread): QueuedItem? =
        lock.withLock {
            if (state.cancelled) {
                retireActiveLocked(thread)
                null
            } else {
                val next = queue.pollFirst()
                if (next == null) {
                    retireActiveLocked(thread)
                }
                next
            }
        }

    private fun retireWorkerIfStillActive(thread: Thread) {
        lock.withLock {
            retireActiveLocked(thread)
        }
    }

    private fun retireActiveLocked(thread: Thread) {
        if (activeThreads.remove(thread)) {
            state.activeCount--
            if (state.activeCount == 0 && queue.isEmpty()) {
                drained.signalAll()
            }
        }
    }

    private fun releaseSlotOnStartFailure(item: QueuedItem) {
        item.onCancel()
        lock.withLock {
            state.activeCount--
            if (state.activeCount == 0 && queue.isEmpty()) {
                drained.signalAll()
            }
        }
    }
}

/**
 * Multiplexed worker loop extracted from [PortalWorkerDriver] so both classes stay well below
 * Detekt's `LargeClass` ceiling while sharing the exact same fail-closed dispatch invariants.
 */
@MazewallInternal
internal class PortalWorkerMuxRunner(
    private val transport: PortalWorkerTransport,
    private val dispatcher: PortalWorkerDispatcher,
    private val maxConcurrency: Int,
    private val callbackLimits: PortalCallbackLimits,
    private val handleTable: WorkerHandleTable,
    private val isStopped: () -> Boolean,
    private val markStopped: () -> Unit,
) {
    private val sendLock = ReentrantLock()
    private val stateLock = Any()
    private val pendingCallbacks = ConcurrentHashMap<Int, PendingCallbackReply>()
    private val fatalFailure = AtomicReference<Throwable?>()

    fun run() {
        val dispatchPool = BoundedPlatformDispatcher(maxConcurrency = maxConcurrency, maxQueueDepth = maxConcurrency)
        try {
            serveLoop(dispatchPool)
        } finally {
            val forceCancel = fatalFailure.get() != null
            if (forceCancel) {
                failPendingCallbacks(requireNotNull(fatalFailure.get()))
            } else {
                failPendingCallbacks(PortalPeerClosedException())
            }
            dispatchPool.shutdownAndAwait(forceCancel = forceCancel, graceMs = SHUTDOWN_GRACE_MS)
            stopMultiplexed()
        }
        fatalFailure.get()?.let(PortalWorkerMuxSupport::raiseWorkerFailure)
    }

    private fun serveLoop(dispatchPool: BoundedPlatformDispatcher) {
        var keepServing = true
        while (keepServing && !isStopped() && fatalFailure.get() == null) {
            keepServing = processReceive(transport.receive(), dispatchPool)
        }
    }

    private fun processReceive(
        received: PortalWorkerReceive,
        dispatchPool: BoundedPlatformDispatcher,
    ): Boolean =
        when (received) {
            PortalWorkerReceive.Idle -> true
            PortalWorkerReceive.PeerClosed -> false
            is PortalWorkerReceive.Failure -> {
                failMultiplexed(received.cause)
                false
            }
            is PortalWorkerReceive.Frame -> dispatchFrame(received, dispatchPool)
        }

    private fun dispatchFrame(
        received: PortalWorkerReceive.Frame,
        dispatchPool: BoundedPlatformDispatcher,
    ): Boolean =
        when (received.frame.kind) {
            PortalKind.CallbackReply -> routeCallbackReply(received)
            PortalKind.Request -> submitRequest(received, dispatchPool)
            PortalKind.Response,
            PortalKind.Error,
            PortalKind.CallbackYield,
            -> {
                closeCapabilitiesSafely(received.capabilities)
                false
            }
        }

    private fun routeCallbackReply(received: PortalWorkerReceive.Frame): Boolean {
        if (received.capabilities.isNotEmpty()) {
            closeCapabilitiesSafely(received.capabilities)
            failMultiplexed(PortalCallException("unexpected file descriptors on multiplexed callback reply"))
            return false
        }
        val frame = received.frame
        val pending = pendingCallbacks.remove(frame.requestId)
        if (pending == null || pending.method != frame.method) {
            failMultiplexed(PortalCallException("unexpected or mismatched CallbackReply for request ${frame.requestId}"))
            return false
        }
        pending.future.complete(frame)
        return true
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Fail closed and release received capabilities if bounded platform dispatch rejects or throws.
    @Suppress("TooGenericExceptionCaught")
    private fun submitRequest(
        received: PortalWorkerReceive.Frame,
        dispatchPool: BoundedPlatformDispatcher,
    ): Boolean =
        try {
            val accepted =
                dispatchPool.trySubmit(
                    task = { handleFrame(received) },
                    onCancel = { closeCapabilitiesSafely(received.capabilities) },
                )
            if (!accepted) {
                closeCapabilitiesSafely(received.capabilities)
                failMultiplexed(PortalCallException("multiplexed worker dispatch queue overflow (maxConcurrency=$maxConcurrency)"))
            }
            accepted
        } catch (rejected: Error) {
            closeCapabilitiesSafely(received.capabilities)
            failMultiplexed(rejected)
            throw rejected
        } catch (rejected: Exception) {
            closeCapabilitiesSafely(received.capabilities)
            failMultiplexed(rejected)
            false
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Catch any unexpected Throwable in post-dispatch build/send so the worker fails closed instead of hanging the broker.
    @Suppress("TooGenericExceptionCaught")
    private fun handleFrame(received: PortalWorkerReceive.Frame) {
        var capabilitiesClosed = false
        val auxScope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = transport.supportsFdTransfer())
        val callbackSession =
            if (dispatcher.supportsCallbacks(received.frame.method)) {
                createCallbackSession(received.frame)
            } else {
                null
            }
        try {
            if (fatalFailure.get() != null) {
                capabilitiesClosed = true
                closeCapabilitiesSafely(received.capabilities)
                return
            }
            val outcome =
                FailureBoundary.runCatchingAll(
                    action = {
                        WorkerDispatchOutcome.Succeeded(invokeMuxMethod(received, auxScope, callbackSession))
                    },
                    onFailure = { failure -> WorkerDispatchOutcome.Failed(PortalWorkerFailureEncoder.unwrapInvocation(failure)) },
                )
            val sessionFailure = callbackSession?.closeIfIdle()
            val capabilityFailure = PortalWorkerMuxSupport.closeWorkerDispatchResources(auxScope, received.capabilities)
            capabilitiesClosed = true
            val fatal = callbackSession?.fatalFailure ?: sessionFailure
            if (fatal != null) {
                capabilityFailure?.takeIf { it !== fatal }?.let(fatal::addSuppressed)
                failMultiplexed(fatal)
                return
            }
            val replyFrame =
                if (callbackSession?.isHostAborted == true) {
                    if (capabilityFailure != null) {
                        failMultiplexed(capabilityFailure)
                        null
                    } else {
                        PortalFrame(
                            PortalKind.Error,
                            received.frame.requestId,
                            received.frame.method,
                            PortalPayload.wrapOwned(PortalRemoteFailureCodec.hostAbortAckPayload()),
                            0,
                        )
                    }
                } else {
                    buildReply(received.frame, outcome, capabilityFailure)
                } ?: return
            sendReply(replyFrame)
        } catch (unexpected: Error) {
            if (!capabilitiesClosed) closeDispatchResourcesSafely(auxScope, received.capabilities)
            failMultiplexed(unexpected)
            throw unexpected
        } catch (unexpected: Exception) {
            if (!capabilitiesClosed) closeDispatchResourcesSafely(auxScope, received.capabilities)
            failMultiplexed(unexpected)
        }
    }

    private fun invokeMuxMethod(
        received: PortalWorkerReceive.Frame,
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        callbackSession: PortalWorkerCallbackSession?,
    ): ByteArray {
        if (received.frame.method == PortalInternalMethods.HANDLE_RELEASE) {
            require(received.capabilities.isEmpty()) { "HANDLE_RELEASE must not carry file descriptors" }
            return dispatcher.releaseHandles(handleTable, received.frame.payload.unsafeBytes())
        }
        return PortalHandleTableScope.withTable(handleTable) {
            PortalAuxiliaryDescriptors.withScope(auxScope) {
                dispatcher.dispatchWithCallbacks(
                    received.frame.method,
                    received.frame.payload.unsafeBytes(),
                    received.capabilities,
                    callbackSession,
                )
            }
        }
    }

    private fun createCallbackSession(request: PortalFrame): PortalWorkerCallbackSession =
        PortalWorkerCallbackSession(
            maxCallbackHops = callbackLimits.maxCallbacksPerCall,
            maxCallbackRequestBytes = PortalWorkerCallbackSession.effectiveMaxRequestBytes(callbackLimits, transport.maxSendPayloadBytes()),
            maxCallbackResponseBytes = callbackLimits.maxCallbackResponseBytes,
            exchangeWire = { yieldPayload -> exchangeCallback(request, yieldPayload) },
            onFatal = ::failMultiplexed,
        )

    private fun exchangeCallback(
        request: PortalFrame,
        yieldPayload: ByteArray,
    ): ByteArray {
        val pending = PendingCallbackReply(request.method)
        val previous = pendingCallbacks.putIfAbsent(request.requestId, pending)
        check(previous == null) { "duplicate pending callback for multiplexed request ${request.requestId}" }
        return try {
            ensureActiveForCallback()
            val yieldFrame = PortalFrame(PortalKind.CallbackYield, request.requestId, request.method, PortalPayload.wrapOwned(yieldPayload), 0)
            sendLock.withLock {
                ensureActiveForCallback()
                transport.send(yieldFrame)
            }
            val reply =
                try {
                    pending.future.get()
                } catch (wrapped: ExecutionException) {
                    PortalWorkerMuxSupport.raiseWorkerFailure(wrapped.cause ?: wrapped)
                } catch (interrupted: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw interrupted
                }
            reply.payload.unsafeBytes()
        } finally {
            pendingCallbacks.remove(request.requestId, pending)
        }
    }

    private fun ensureActiveForCallback() {
        fatalFailure.get()?.let(PortalWorkerMuxSupport::raiseWorkerFailure)
        if (isStopped()) PortalWorkerMuxSupport.raiseWorkerFailure(PortalPeerClosedException())
    }

    private fun buildReply(
        request: PortalFrame,
        outcome: WorkerDispatchOutcome,
        capabilityFailure: Throwable?,
    ): PortalFrame? =
        when (outcome) {
            is WorkerDispatchOutcome.Succeeded -> {
                if (capabilityFailure != null) {
                    failMultiplexed(capabilityFailure)
                    null
                } else {
                    PortalFrame(PortalKind.Response, request.requestId, request.method, PortalPayload.wrapOwned(outcome.payload), 0)
                }
            }
            is WorkerDispatchOutcome.Failed -> {
                PortalWorkerFailureEncoder
                    .buildErrorPayload(outcome.cause, capabilityFailure, transport.maxSendPayloadBytes()) { fatal ->
                        failMultiplexed(fatal)
                        null
                    }?.let { encoded ->
                        PortalFrame(PortalKind.Error, request.requestId, request.method, encoded, 0)
                    }
            }
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Any reply transport Throwable must escalate as fatal and wake the receive loop via transport.retire().
    @Suppress("TooGenericExceptionCaught")
    private fun sendReply(replyFrame: PortalFrame) {
        try {
            sendLock.withLock {
                if (fatalFailure.get() == null) {
                    transport.send(replyFrame)
                }
            }
        } catch (sendFailure: Error) {
            failMultiplexed(sendFailure)
            throw sendFailure
        } catch (sendFailure: Exception) {
            failMultiplexed(sendFailure)
        }
    }

    private fun closeDispatchResourcesSafely(
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        capabilities: List<Capability.ReadFd>,
    ) {
        PortalWorkerMuxSupport.closeWorkerDispatchResources(auxScope, capabilities)?.let(::failMultiplexed)
    }

    private fun closeCapabilitiesSafely(capabilities: List<Capability.ReadFd>) {
        PortalWorkerMuxSupport.closeWorkerCapabilitiesOutcome(capabilities)?.let(::failMultiplexed)
    }

    private fun failPendingCallbacks(failure: Throwable) {
        val snapshot = pendingCallbacks.entries.toList()
        for ((requestId, pending) in snapshot) {
            if (pendingCallbacks.remove(requestId, pending)) {
                pending.future.completeExceptionally(failure)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record transport retirement failure without masking the primary fatal error that triggered worker stop.
    @Suppress("TooGenericExceptionCaught")
    private fun failMultiplexed(failure: Throwable) {
        synchronized(stateLock) {
            markStopped()
            val current = fatalFailure.get()
            fatalFailure.set(if (current == null) failure else CleanupFailures.merge(current, failure))
        }
        failPendingCallbacks(failure)
        try {
            transport.retire()
        } catch (cleanup: Error) {
            synchronized(stateLock) {
                val current = fatalFailure.get()
                fatalFailure.set(if (current == null) cleanup else CleanupFailures.merge(current, cleanup))
            }
            throw cleanup
        } catch (cleanup: Exception) {
            synchronized(stateLock) {
                val current = fatalFailure.get()
                fatalFailure.set(if (current == null) cleanup else CleanupFailures.merge(current, cleanup))
            }
        }
    }

    private fun stopMultiplexed() {
        synchronized(stateLock) {
            markStopped()
        }
    }

    private companion object {
        const val SHUTDOWN_GRACE_MS = 1_000L
    }
}
