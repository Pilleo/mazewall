package io.mazewall.portal

import io.mazewall.enforcer.api.execution.InvocationDiagnostics
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong

/** Bounded host mapping/transport dispatch; only the child executes protected service code. */
internal class PortalOperationOwner(
    private val identity: Any,
    private val limits: PortalRuntimeLimits,
    private val admission: PortalCallAdmission = PortalCallAdmission(limits),
    private val checkAdmission: () -> Unit = {},
) {
    private class Admission(
        val lease: AutoCloseable,
        var snapshotting: Boolean = false,
    )

    private val lock = Any()
    private var accepting = true
    private val live = LinkedHashMap<OwnedPortalInvocation<*>, Admission>()
    private val encoding = ThreadLocal<Boolean>()
    private val admitted = AtomicLong()
    private val rejected = AtomicLong()
    private val cancellationRequests = AtomicLong()
    private val delivered = AtomicLong()
    private val ended = AtomicLong()
    private val dispatch = ThreadPoolExecutor(
        limits.workers,
        limits.workers,
        0L,
        TimeUnit.MILLISECONDS,
        LinkedBlockingQueue(limits.maxAdmissions),
        Thread
            .ofVirtual()
            .name("portal-host-dispatch-", 0)
            .inheritInheritableThreadLocals(false)
            .factory(),
        ThreadPoolExecutor.AbortPolicy(),
    )

    fun <T> submit(
        action: Callable<T>,
        timeout: Duration? = null,
    ): InvocationHandle<T> {
        val invocation = OwnedPortalInvocation(this, PortalInvocationRetirement(identity, deadline(timeout)), action)
        try {
            synchronized(lock) {
                if (!accepting) throw PortalCallException("Portal operation admission is closed", PortalInvocationEvidence.NOT_STARTED)
                checkAdmission()
                live[invocation] = Admission(admission.enter(0, 0))
                admitted.incrementAndGet()
            }
            try {
                dispatch.execute(invocation)
            } catch (rejected: RejectedExecutionException) {
                this.rejected.incrementAndGet()
                invocation.reject(PortalCallException("Portal dispatch stopped before execution", PortalInvocationEvidence.NOT_STARTED, rejected))
            }
        } catch (notAdmitted: PortalCallException) {
            rejected.incrementAndGet()
            invocation.reject(notAdmitted)
        }
        return invocation
    }

    @Suppress("TooGenericExceptionCaught") // Every registered encoder must return its lease even on a fatal error.
    fun <T, L : AutoCloseable> submitSnapshot(
        reserve: () -> L,
        timeout: Duration? = null,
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
                    reserve()
                } catch (failure: Throwable) {
                    count.close()
                    throw failure
                }
                live[invocation] = Admission(AutoCloseable { count.use { lease.close() } }, snapshotting = true)
                admitted.incrementAndGet()
                lease
            }
            val previous = encoding.get()
            encoding.set(true)
            val task = try {
                encode(bytes)
            } finally {
                if (previous == null) encoding.remove() else encoding.set(previous)
            }
            synchronized(lock) {
                checkOpenForSnapshot(deadline)
                invocation.setSnapshot(task)
                dispatch.execute(invocation)
                live.getValue(invocation).snapshotting = false
            }
        } catch (fatal: Error) {
            rejected.incrementAndGet()
            invocation.reject(fatal)
            throw fatal
        } catch (failure: Throwable) {
            rejected.incrementAndGet()
            invocation.reject(failure)
        }
        return invocation
    }

    private fun deadline(timeout: Duration?): Deadline {
        val configured = Duration.ofMillis(limits.callTimeoutMs)
        val bounded = minOf(timeout ?: configured, configured)
        return Deadline.afterMillis(bounded.toMillis())
    }

    private fun checkOpenForSnapshot(deadline: Deadline) {
        if (!accepting || deadline.isExpired()) {
            throw PortalCallException("Portal operation admission closed or expired during snapshot", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    fun finished(invocation: OwnedPortalInvocation<*>) {
        dispatch.remove(invocation)
        synchronized(lock) {
            live.remove(invocation)?.lease?.close()
        }
    }

    fun diagnostics(): InvocationDiagnostics = InvocationDiagnostics(admitted.get(), rejected.get(), cancellationRequests.get(), delivered.get(), ended.get())

    fun unfinishedInvocations(): Int = synchronized(lock) { live.size }

    fun recordCancellation() {
        cancellationRequests.incrementAndGet()
    }

    fun recordDelivery() {
        delivered.incrementAndGet()
    }

    fun recordEnd() {
        ended.incrementAndGet()
    }

    fun assertExternalClose() {
        check(PortalInvocationRetirement.deadline(identity) == null) { "cannot close a Portal runtime from its own operation mapping" }
        check(encoding.get() != true) { "cannot close a Portal runtime from its own snapshot encoder" }
    }

    fun stop() {
        assertExternalClose()
        val retained = synchronized(lock) {
            accepting = false
            live.filterValues { !it.snapshotting }.keys.toList()
        }
        retained.forEach { it.requestCancellation() }
        dispatch.shutdown()
    }

    fun await(deadline: Deadline): Boolean {
        return try {
            if (!dispatch.awaitTermination(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS)) return false
            val pending = synchronized(lock) { live.keys.toList() }
            pending.forEach { it.executionEnd().toCompletableFuture().get(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS) }
            true
        } catch (_: TimeoutException) {
            false
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
    }
}
