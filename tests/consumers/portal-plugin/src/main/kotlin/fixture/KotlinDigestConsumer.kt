package fixture

import io.mazewall.enforcer.api.execution.ExecutionEnd
import io.mazewall.portal.PortalOperationCall
import io.mazewall.portal.PortalRuntime
import io.mazewall.portal.PortalServiceId
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

fun main() {
    val worker = PortalRuntime.open(JavaDigestConsumer.configuration()).use { runtime ->
        val child = JavaDigestConsumer.readyWorker(runtime)
        verifyQueuedDigest(runtime)
        child
    }
    JavaDigestConsumer.requireRetired(worker)
    println("KOTLIN_DIGEST_WORKER_OK")
}

private fun verifyQueuedDigest(runtime: PortalRuntime) {
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    val holdDispatcher = runtime.prepare(
        Digest::class.java,
        PortalServiceId("digest"),
        PortalOperationCall { service: Digest, input: ByteArray ->
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS)) { "held dispatcher was not released" }
            service.sha256(input)
        },
    )
    val active = holdDispatcher.submit("abc".encodeToByteArray())
    try {
        check(entered.await(5, TimeUnit.SECONDS)) { "dispatcher never entered the hold" }
        val operation = runtime.bind(DigestPortalStub.SHA256_OPERATION)
        val input = "abc".encodeToByteArray()
        val expired = operation.submit(input, Duration.ofMillis(25))
        val queued = operation.submit(input)
        val queuedResult = queued.result().toCompletableFuture()
        input.fill(0)
        try {
            queuedResult.get(100, TimeUnit.MILLISECONDS)
            error("queued call completed while the only dispatcher was held")
        } catch (_: TimeoutException) {
            // The held dispatcher makes the mutation and the smaller timeout deterministic.
        }
        release.countDown()
        check(HexFormat.of().formatHex(active.result().toCompletableFuture().get(5, TimeUnit.SECONDS)) == JavaDigestConsumer.ABC_SHA256)
        check(HexFormat.of().formatHex(queuedResult.get(5, TimeUnit.SECONDS)) == JavaDigestConsumer.ABC_SHA256)
        check(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS) is ExecutionEnd.Finished)
        check(expired.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS) is ExecutionEnd.NotStarted)
    } finally {
        release.countDown()
    }
}
