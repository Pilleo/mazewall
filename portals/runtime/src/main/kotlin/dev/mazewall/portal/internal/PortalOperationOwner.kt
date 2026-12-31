package dev.mazewall.portal.internal
import dev.mazewall.enforcer.api.execution.InvocationDiagnostics
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRuntimeLimits
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal data class PortalAdmissionRetirement(
    val complete: Boolean,
    val failure: Throwable? = null,
)

/** Bounded host mapping/transport dispatch; only the child executes protected service code. */
internal class PortalOperationOwner(
    private val identity: Any,
    private val limits: PortalRuntimeLimits,
    private val admission: PortalCallAdmission = PortalCallAdmission(limits),
    private val checkAdmission: () -> Unit = {},
    maxConcurrencyPerWorker: Int = 1,
) {
    private sealed interface AdmissionPhase {
        data object Active : AdmissionPhase

        data class PendingRetirement(
            val completion: (Throwable?) -> Unit,
            val failure: Throwable? = null,
        ) : AdmissionPhase

        data class Retiring(
            val completion: (Throwable?) -> Unit,
            val failure: Throwable? = null,
            val retryRequested: Boolean = false,
        ) : AdmissionPhase

        data object Retired : AdmissionPhase
    }

    private class Admission(
        val retire: () -> PortalAdmissionRetirement,
        var snapshotting: Boolean = false,
    ) {
        var phase: AdmissionPhase = AdmissionPhase.Active
    }

    private sealed interface AdmissionGate {
        data object Open : AdmissionGate

        data object Closed : AdmissionGate
    }

    private data class OperationMetrics(
        val admitted: Long = 0L,
        val rejected: Long = 0L,
        val cancellationRequests: Long = 0L,
        val delivered: Long = 0L,
        val ended: Long = 0L,
    )

    private val lock = Any()
    private var gate: AdmissionGate = AdmissionGate.Open
    private val live = LinkedHashMap<OwnedPortalInvocation<*>, Admission>()
    private val encoding: ScopedValue<Boolean> = ScopedValue.newInstance()
    private val metrics = AtomicReference(OperationMetrics())
    private val queueLock = Any()
    private val pendingQueue = ArrayDeque<OwnedPortalInvocation<*>>()
    private val dispatchPermits = Semaphore(
        (limits.workers.toLong() * maxConcurrencyPerWorker.toLong()).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt(),
        true,
    )
    private val dispatch = Executors.newThreadPerTaskExecutor(
        Thread
            .ofVirtual()
            .name("portal-host-dispatch-", 0)
            .inheritInheritableThreadLocals(false)
            .factory(),
    )

    private fun executeInvocation(invocation: OwnedPortalInvocation<*>) {
        synchronized(queueLock) {
            pendingQueue.addLast(invocation)
        }
        drainPendingDispatches()
    }

    private fun drainPendingDispatches() {
        while (true) {
            if (!dispatchPermits.tryAcquire()) return
            val candidate = synchronized(queueLock) {
                pendingQueue.removeFirstOrNull()
            }
            if (candidate == null) {
                dispatchPermits.release()
                if (synchronized(queueLock) { pendingQueue.isEmpty() }) return
                continue
            }
            if (candidate.isEnded()) {
                dispatchPermits.release()
                continue
            }
            val next = candidate
            try {
                dispatch.execute {
                    try {
                        next.run()
                    } finally {
                        dispatchPermits.release()
                        drainPendingDispatches()
                    }
                }
            } catch (rejected: RejectedExecutionException) {
                dispatchPermits.release()
                metrics.updateAndGet { it.copy(rejected = it.rejected + 1L) }
                next.reject(PortalCallException("Portal dispatch stopped before execution", PortalInvocationEvidence.NOT_STARTED, rejected))
            }
        }
    }

    fun <T> submit(
        action: Callable<T>,
        timeout: Duration? = null,
    ): InvocationHandle<T> {
        val invocation = OwnedPortalInvocation(this, PortalInvocationRetirement(identity, deadline(timeout)), action)
        try {
            synchronized(lock) {
                if (gate !is AdmissionGate.Open) throw PortalCallException("Portal operation admission is closed", PortalInvocationEvidence.NOT_STARTED)
                checkAdmission()
                val count = admission.enter(0, 0)
                live[invocation] = Admission({
                    count.close()
                    PortalAdmissionRetirement(true)
                })
                metrics.updateAndGet { it.copy(admitted = it.admitted + 1L) }
            }
            try {
                executeInvocation(invocation)
            } catch (rejected: RejectedExecutionException) {
                metrics.updateAndGet { it.copy(rejected = it.rejected + 1L) }
                invocation.reject(PortalCallException("Portal dispatch stopped before execution", PortalInvocationEvidence.NOT_STARTED, rejected))
            }
        } catch (notAdmitted: PortalCallException) {
            metrics.updateAndGet { it.copy(rejected = it.rejected + 1L) }
            invocation.reject(notAdmitted)
        }
        return invocation
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Convert non-fatal snapshot/encode Exceptions to rejected InvocationHandle; retire leases and rethrow Errors.
    fun <T, L> submitSnapshot(
        reserve: (Deadline) -> L,
        timeout: Duration? = null,
        retire: (L) -> PortalAdmissionRetirement,
        encode: (L) -> Callable<T>,
    ): InvocationHandle<T> {
        val deadline = deadline(timeout)
        val invocation = OwnedPortalInvocation<T>(this, PortalInvocationRetirement(identity, deadline))
        try {
            val bytes = synchronized(lock) {
                checkOpenForSnapshot(deadline)
                checkAdmission()
                val count = admission.enter(0, 0)
                val lease = try {
                    reserve(deadline)
                } catch (failure: Throwable) {
                    count.close()
                    throw failure
                }
                live[invocation] = Admission({
                    retire(lease).also { if (it.complete) count.close() }
                }, snapshotting = true)
                metrics.updateAndGet { it.copy(admitted = it.admitted + 1L) }
                lease
            }
            val task = ScopedValue.where(encoding, true).call<Callable<T>, Throwable> { encode(bytes) }
            synchronized(lock) {
                checkOpenForSnapshot(deadline)
                invocation.setSnapshot(task)
                live.getValue(invocation).snapshotting = false
            }
            executeInvocation(invocation)
        } catch (fatal: Error) {
            metrics.updateAndGet { it.copy(rejected = it.rejected + 1L) }
            invocation.reject(fatal)
            throw fatal
        } catch (failure: Exception) {
            metrics.updateAndGet { it.copy(rejected = it.rejected + 1L) }
            invocation.reject(failure)
        }
        return invocation
    }

    fun <T, L : AutoCloseable> submitSnapshot(
        reserve: (Deadline) -> L,
        timeout: Duration? = null,
        encode: (L) -> Callable<T>,
    ): InvocationHandle<T> =
        submitSnapshot(reserve, timeout, {
        it.close()
        PortalAdmissionRetirement(true)
    }, encode)

    private fun deadline(timeout: Duration?): Deadline {
        val configured = Duration.ofMillis(limits.callTimeoutMs)
        val bounded = minOf(timeout ?: configured, configured)
        return Deadline.afterMillis(bounded.toMillis())
    }

    private fun checkOpenForSnapshot(deadline: Deadline) {
        if (gate !is AdmissionGate.Open || deadline.isExpired()) {
            throw PortalCallException("Portal operation admission closed or expired during snapshot", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    fun finished(
        invocation: OwnedPortalInvocation<*>,
        completion: (Throwable?) -> Unit,
    ) {
        synchronized(queueLock) { pendingQueue.remove(invocation) }
        val entry = synchronized(lock) { live[invocation] }
        if (entry == null) {
            completion(null)
            return
        }
        synchronized(entry) {
            if (entry.phase is AdmissionPhase.Active) {
                entry.phase = AdmissionPhase.PendingRetirement(completion)
            }
        }
        retire(invocation)
    }

    private sealed interface RetireStep {
        data object Stop : RetireStep

        data object Retry : RetireStep

        data class Completed(
            val completion: (Throwable?) -> Unit,
            val failure: Throwable?,
        ) : RetireStep
    }

    private fun retire(invocation: OwnedPortalInvocation<*>) {
        val entry = synchronized(lock) { live[invocation] } ?: return
        while (tryClaimRetirement(entry)) {
            val outcome = runRetirementAttempt(entry)
            when (val step = finishRetirementAttempt(entry, outcome)) {
                is RetireStep.Completed -> {
                    synchronized(lock) { live.remove(invocation) }
                    step.completion(step.failure)
                    return
                }
                RetireStep.Retry -> continue
                RetireStep.Stop -> return
            }
        }
    }

    private fun tryClaimRetirement(entry: Admission): Boolean =
        synchronized(entry) {
            when (val current = entry.phase) {
                is AdmissionPhase.PendingRetirement -> {
                    entry.phase = AdmissionPhase.Retiring(current.completion, current.failure, retryRequested = false)
                    true
                }
                is AdmissionPhase.Retiring -> {
                    entry.phase = current.copy(retryRequested = true)
                    false
                }
                AdmissionPhase.Active, AdmissionPhase.Retired -> false
            }
        }

    private fun runRetirementAttempt(entry: Admission): PortalAdmissionRetirement {
        var outcome: PortalAdmissionRetirement? = null
        try {
            return entry.retire().also { outcome = it }
        } finally {
            if (outcome == null) {
                synchronized(entry) {
                    val current = entry.phase
                    if (current is AdmissionPhase.Retiring) {
                        entry.phase = AdmissionPhase.PendingRetirement(current.completion, current.failure)
                    }
                }
            }
        }
    }

    private fun finishRetirementAttempt(
        entry: Admission,
        outcome: PortalAdmissionRetirement,
    ): RetireStep =
        synchronized(entry) {
            val current = entry.phase as? AdmissionPhase.Retiring ?: return@synchronized RetireStep.Stop
            val mergedFailure = mergeFailure(current.failure, outcome.failure)
            when {
                outcome.complete -> {
                    entry.phase = AdmissionPhase.Retired
                    RetireStep.Completed(current.completion, mergedFailure)
                }
                current.retryRequested -> {
                    entry.phase = AdmissionPhase.Retiring(current.completion, mergedFailure, retryRequested = false)
                    RetireStep.Retry
                }
                else -> {
                    entry.phase = AdmissionPhase.PendingRetirement(current.completion, mergedFailure)
                    RetireStep.Stop
                }
            }
        }

    private fun mergeFailure(
        previous: Throwable?,
        next: Throwable?,
    ): Throwable? =
        when {
            next == null -> previous
            previous == null -> next
            else -> CleanupFailures.merge(previous, next)
        }

    fun diagnostics(): InvocationDiagnostics = metrics.get().let { InvocationDiagnostics(it.admitted, it.rejected, it.cancellationRequests, it.delivered, it.ended) }

    fun unfinishedInvocations(): Int = synchronized(lock) { live.size }

    fun recordCancellation() {
        metrics.updateAndGet { it.copy(cancellationRequests = it.cancellationRequests + 1L) }
    }

    fun recordDelivery() {
        metrics.updateAndGet { it.copy(delivered = it.delivered + 1L) }
    }

    fun recordEnd() {
        metrics.updateAndGet { it.copy(ended = it.ended + 1L) }
    }

    fun assertExternalClose() {
        check(PortalInvocationRetirement.deadline(identity) == null) { "cannot close a Portal runtime from its own operation mapping" }
        check(!encoding.orElse(false)) { "cannot close a Portal runtime from its own snapshot encoder" }
    }

    fun stop() {
        assertExternalClose()
        val retained = synchronized(lock) {
            gate = AdmissionGate.Closed
            live.filterValues { !it.snapshotting }.keys.toList()
        }
        retained.forEach { val _ = it.requestCancellation() }
        dispatch.shutdown()
    }

    fun await(deadline: Deadline): Boolean {
        return try {
            if (!dispatch.awaitTermination(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS)) return false
            val pending = synchronized(lock) { live.keys.toList() }
            pending.forEach(::retire)
            pending.forEach { it.executionEnd().toCompletableFuture().get(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS) }
            true
        } catch (_: TimeoutException) {
            false
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }
}
