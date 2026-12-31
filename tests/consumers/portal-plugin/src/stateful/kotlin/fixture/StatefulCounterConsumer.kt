package fixture

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalServiceHealthState
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalStateLostException
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit.SECONDS

fun main() {
    val config = JavaDigestConsumer.configuration()
    val counter = PortalServiceId("stateful-counter")
    val dead = PortalRuntime.open(config).use { runtime ->
        val pid = runtime.warmUp(listOf(counter.value)).single().workerPids.single()
        val worker = ProcessHandle.of(pid).orElseThrow()
        check(worker.parent().orElseThrow().pid() == ProcessHandle.current().pid())
        val increment = runtime.bind(CounterPortalStub.INCREMENT_OPERATION)
        val workerPid = runtime.bind(CounterPortalStub.WORKERPID_OPERATION)
        val calls = (1..3).map { increment.submit(Unit) }
        check(calls.map { it.awaitResult() } == listOf(1L, 2L, 3L))
        calls.forEach { check(it.awaitEnd() is ExecutionEnd.Finished) }
        check(workerPid.submit(Unit).awaitResult() == pid)

        val businessError = runtime.bind(CounterPortalStub.REJECT_OPERATION).submit(Unit)
        val rejection = businessError.awaitFailure()
        check(rejection is PortalRemoteCallException) { rejection }
        check(rejection.evidence == PortalInvocationEvidence.COMPLETED)
        check(rejection.remoteType == IOException::class.java.name)
        check(rejection.remoteMessage == "counter rejected the request")
        check(businessError.awaitEnd() is ExecutionEnd.Finished)
        verifyQueuedCancellation(runtime, counter)
        check(increment.submit(Unit).awaitResult() == 5L)

        check(worker.destroyForcibly())
        JavaDigestConsumer.requireRetired(worker)
        val observedLoss = increment.submit(Unit)
        val failedCall = observedLoss.awaitFailure()
        check(failedCall is PortalCallException && failedCall.evidence == PortalInvocationEvidence.UNKNOWN_COMPLETION)
        observedLoss.awaitEnd()
        val health = runtime.health().single { it.isolationGroup == "stateful-counter" }
        check(health.state == PortalServiceHealthState.STATE_LOST && health.workerPids.isEmpty()) { health }
        val rejected = increment.submit(Unit)
        val end = rejected.awaitEnd()
        check(end is ExecutionEnd.NotStarted && end.failure is PortalStateLostException) { end }
        check(runtime.health().single { it.isolationGroup == "stateful-counter" }.workerPids.isEmpty())
        worker
    }
    val replacement = PortalRuntime.open(config).use { runtime ->
        val recoveredPid = runtime.warmUp(listOf(counter.value)).single().workerPids.single()
        check(recoveredPid != dead.pid())
        check(runtime.bind(CounterPortalStub.INCREMENT_OPERATION).submit(Unit).awaitResult() == 1L)
        ProcessHandle.of(recoveredPid).orElseThrow()
    }
    JavaDigestConsumer.requireRetired(replacement)
    println("PORTAL_STATEFUL_COUNTER_OK")
}

private fun verifyQueuedCancellation(runtime: PortalRuntime, counter: PortalServiceId) {
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    val held = runtime.prepare(Counter::class.java, counter) { service, _: Unit ->
        entered.countDown()
        check(release.await(10, SECONDS))
        service.increment()
    }.submit(Unit)
    try {
        check(entered.await(10, SECONDS))
        val cancelled = runtime.bind(CounterPortalStub.INCREMENT_OPERATION).submit(Unit)
        check(cancelled.requestCancellation() == CancellationDisposition.REQUESTED)
        check(cancelled.awaitEnd() is ExecutionEnd.NotStarted)
    } finally {
        release.countDown()
    }
    check(held.awaitResult() == 4L)
}

private fun <T> InvocationHandle<T>.awaitResult(): T = result().toCompletableFuture().get(10, SECONDS)

private fun InvocationHandle<*>.awaitEnd(): ExecutionEnd = executionEnd().toCompletableFuture().get(10, SECONDS)

private fun InvocationHandle<*>.awaitFailure(): Throwable = try {
    awaitResult()
    error("Expected the invocation to fail")
} catch (failure: ExecutionException) {
    checkNotNull(failure.cause)
}
