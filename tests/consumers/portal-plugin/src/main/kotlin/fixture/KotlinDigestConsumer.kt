package fixture

import io.mazewall.portal.PortalRuntime
import java.util.HexFormat

fun main() {
    val worker = PortalRuntime.open(JavaDigestConsumer.configuration()).use { runtime ->
        val child = JavaDigestConsumer.readyWorker(runtime)
        val digest = runtime.get(Digest::class.java).sha256("abc".encodeToByteArray())
        check(HexFormat.of().formatHex(digest) == JavaDigestConsumer.ABC_SHA256) { "unexpected worker digest" }
        child
    }
    JavaDigestConsumer.requireRetired(worker)
    println("KOTLIN_DIGEST_WORKER_OK")
}
