package fixture

import io.mazewall.portal.PortalRuntime
import java.util.HexFormat
import java.util.concurrent.TimeUnit

fun main() {
    val worker = PortalRuntime.open(JavaDigestConsumer.configuration()).use { runtime ->
        val child = JavaDigestConsumer.readyWorker(runtime)
        val digest = runtime.bind(DigestPortalStub.SHA256_OPERATION).submit("abc".encodeToByteArray()).result().toCompletableFuture().get(5, TimeUnit.SECONDS)
        check(HexFormat.of().formatHex(digest) == JavaDigestConsumer.ABC_SHA256) { "unexpected worker digest" }
        child
    }
    JavaDigestConsumer.requireRetired(worker)
    println("KOTLIN_DIGEST_WORKER_OK")
}
