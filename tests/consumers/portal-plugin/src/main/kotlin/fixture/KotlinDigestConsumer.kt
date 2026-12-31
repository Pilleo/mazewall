package fixture

import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.portal.PortalOperationCall
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeConfig
import dev.mazewall.portal.PortalServiceId
import java.time.Duration
import java.nio.file.Files
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

fun main() {
    check(PortalRuntimeConfig.loadBaseline().manifests.any { it.serviceId == PortalServiceId("digest") })
    check(PortalRuntimeConfig(manifests = emptyList()).capacityPlan().groups.isEmpty())
    val worker = PortalRuntime.open(JavaDigestConsumer.configuration()).use { runtime ->
        val child = JavaDigestConsumer.readyWorker(runtime)
        verifyQueuedDigest(runtime)
        child
    }
    JavaDigestConsumer.requireRetired(worker)
    verifyQueuedFile()
    println("KOTLIN_DIGEST_WORKER_OK")
}

private fun verifyQueuedFile() {
    val directory = Files.createTempDirectory("portal-file-input")
    val input = directory.resolve("input")
    val contents = ByteArray(256 * 1024) { (it % 251).toByte() }
    val expected = MessageDigest.getInstance("SHA-256").digest(contents)
    Files.write(input, contents)
    try {
        val child = PortalRuntime.open(JavaDigestConsumer.withGrants(directory)).use { runtime ->
            val worker = JavaDigestConsumer.readyWorker(runtime)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val hold = runtime.prepare(
                Digest::class.java,
                PortalServiceId("digest"),
                PortalOperationCall { service: Digest, bytes: ByteArray ->
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    service.sha256(bytes)
                },
            ).submit(byteArrayOf(1))
            try {
                check(entered.await(5, TimeUnit.SECONDS))
                val operation = runtime.bind(DigestPortalStub.SHA256FILE_OPERATION)
                val queued = JavaDigestConsumer.grant(runtime).use { operation.submit(it) }
                JavaDigestConsumer.grant(runtime).use { original ->
                    val cancelled = operation.submit(original)
                    check(cancelled.requestCancellation() == CancellationDisposition.REQUESTED)
                    check(cancelled.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS) is ExecutionEnd.NotStarted)
                    check(original.read(ByteArray(1)) == 1)
                }
                release.countDown()
                hold.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
                check(expected.contentEquals(queued.result().toCompletableFuture().get(5, TimeUnit.SECONDS)))
                check(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS) is ExecutionEnd.Finished)
            } finally {
                release.countDown()
            }
            worker
        }
        JavaDigestConsumer.requireRetired(child)
    } finally {
        Files.deleteIfExists(input)
        Files.delete(directory)
    }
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
        val nested = runtime.bind(DigestPortalStub.SHA256NESTED_OPERATION)
        val queued = nested.submit(Digest.Envelope(Digest.Payload(input)))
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
