package fixture

import io.mazewall.enforcer.api.execution.ExecutionEnd
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalGrantRecipient
import io.mazewall.portal.PortalGrantRoot
import io.mazewall.portal.PortalGrantRootId
import io.mazewall.portal.PortalGrantRoots
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalReadGrant
import io.mazewall.portal.PortalRuntime
import io.mazewall.portal.PortalRuntimeConfig
import io.mazewall.portal.PortalServiceId
import java.nio.file.Files
import java.util.HexFormat
import java.util.concurrent.TimeUnit

fun main() {
    val directory = Files.createTempDirectory("portal-scoped-input")
    val input = directory.resolve("input")
    Files.writeString(input, "abc")
    val primary = PortalServiceId("digest")
    val secondary = PortalServiceId("digest-secondary")
    val inputs = PortalGrantRootId("inputs")
    val archive = PortalGrantRootId("archive")
    val baseline = JavaDigestConsumer.withGrants(directory)
    val roots = PortalGrantRoots.scoped(
        listOf(PortalGrantRoot(inputs, directory), PortalGrantRoot(archive, directory)),
        listOf(PortalGrantRecipient(inputs, primary), PortalGrantRecipient(inputs, secondary), PortalGrantRecipient(archive, primary)),
    )
    val scoped = PortalRuntimeConfig.loadBaseline(Digest::class.java.classLoader, baseline.workerBundleCache, baseline.limits, roots)
    try {
        val workers = PortalRuntime.open(scoped).use { runtime ->
            val service = runtime.get(Digest::class.java, primary)
            val operation = runtime.bind(DigestPortalStub.SHA256SCOPEDFILE_OPERATION, primary)
            runtime.openReadOnly(primary, inputs, "input").use { grant ->
                requireDigest(service.sha256ScopedFile(grant))
            }
            val queued = runtime.openReadOnly(primary, DigestPortalStub.GRANT_ROOT_INPUTS, "input").use { operation.submit(it) }
            requireDigest(queued.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            check(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS) is ExecutionEnd.Finished)

            runtime.openReadOnly(secondary, inputs, "input").use { reject(service, it) }
            runtime.openReadOnly(primary, DigestPortalStub.GRANT_ROOT_ARCHIVE, "input").use { wrong ->
                // SUPPRESSION-RATIONALE: [type-erasure-proof] Intentionally forge wrong grant type parameter to verify runtime rejection.
                @Suppress("UNCHECKED_CAST")
                val forged = wrong as PortalReadGrant<DigestPortalStub.GrantRoot_INPUTS>
                val rejected = operation.submit(forged)
                val end = rejected.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                check(end is ExecutionEnd.NotStarted && end.failure is PortalCallException)
                check(forged.asReadFd().read(ByteArray(3)) == 3)
            }
            PortalRuntime.open(scoped).use { foreign ->
                foreign.openReadOnly(primary, inputs, "input").use { reject(service, it) }
            }
            PortalRuntime.open(baseline).use { legacy ->
                legacy.openReadOnly(primary, inputs, "input").use { reject(service, it) }
            }
            runtime.health().flatMap { health -> health.workerPids.map { ProcessHandle.of(it).orElseThrow() } }
        }
        check(workers.size == 2)
        workers.forEach(JavaDigestConsumer::requireRetired)
        println("PORTAL_SCOPED_GRANTS_OK")
    } finally {
        Files.delete(input)
        Files.delete(directory)
    }
}

private fun reject(service: Digest, grant: Capability.ReadFd) {
    try {
        service.sha256ScopedFile(grant)
        error("Rejected grant reached the worker")
    } catch (rejected: PortalCallException) {
        check(rejected.evidence == PortalInvocationEvidence.NOT_STARTED)
    }
    check(grant.read(ByteArray(3)) == 3)
}

private fun requireDigest(digest: ByteArray) {
    check(HexFormat.of().formatHex(digest) == JavaDigestConsumer.ABC_SHA256)
}
