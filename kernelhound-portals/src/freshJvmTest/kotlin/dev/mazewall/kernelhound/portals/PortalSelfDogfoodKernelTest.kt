@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.portals

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalHandles
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.testing.PortalLoopbackFault
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class PortalSelfDogfoodKernelTest : BaseIntegrationTest() {
    @Test
    fun `audit 3 - Portals v5 capabilities, blobs, callbacks, handles, and EIO faults pass two-domain leak audit`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditPortalsV5TwoDomainBody")
    }

    fun auditPortalsV5TwoDomainBody() {
        val root = Files.createTempDirectory("mazewall-dogfood-portal-").toRealPath()
        try {
            val grantedFile = Files.writeString(root.resolve("granted.txt"), "dogfood-granted-fd")
            val catalogDir = Files.createDirectory(root.resolve("catalog"))
            val catalogItem = Files.writeString(catalogDir.resolve("entry.txt"), "dogfood-catalog-entry")
            val hostSpec = buildHostCallbackSpec(catalogDir)
            PortalLoopbackHarness.open(DogfoodPortalContract::class.java, DogfoodPortalWorkerImpl()).use { harness ->
                harness.openReadOnly(grantedFile).use { grant ->
                    val fx = PortalFixture(harness, grant, catalogDir, catalogItem, hostSpec)
                    verifyPortalCleanRoundTrip(fx)
                    verifyPortalHostAbortAndQuotaFault(fx)
                    verifyPortalHandleRestart(fx)
                    verifyPortalHostCallbackEioFault(fx)
                }
            }
        } finally {
            KernelHound.shutdown()
            root.toFile().deleteRecursively()
        }
    }

    private fun buildHostCallbackSpec(catalogDir: Path): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName("dogfood-portal-host-callback")
            .diskPolicy(
                DiskPolicy.Forbidden(
                    allowedReadOnlyPathPrefixes = setOf(catalogDir.toString()),
                    ignoreClasspathJars = true,
                    allowFileBackedMmap = false,
                ),
            ).networkPolicy(NetworkPolicy.Restricted(forbidExternalTcp = true, forbidDns = true))
            .descendantPolicy(DescendantPolicy.ForbidExec)
            .forbidFdLeaks(true)
            .allowIoUring(false)
            .orphanWindow(Duration.ZERO)
            .build()

    private fun <T> runTwoDomain(
        fx: PortalFixture,
        block: () -> T,
    ): T =
        PortalKernelHound.assertTwoDomainIoBoundaryValue(
            harness = fx.harness,
            hostCallbackSpec = fx.hostSpec,
            grantedCapabilities = listOf(fx.grant),
            forbidUnclosedPortalHandles = true,
            workerConfigure = { it.forbidFdLeaks(true).orphanWindow(Duration.ZERO) },
            block = block,
        ) ?: error("Expected live Linux seccomp_unotify support for Audit 3")

    private fun verifyPortalCleanRoundTrip(fx: PortalFixture) {
        val callback = HostEntryCallback { name -> PortalDogfoodCatalogReader.readEntry(fx.catalogDir, name) }
        val output =
            runTwoDomain(fx) {
                PortalBlob.fromBytes("dogfood-portal-blob".toByteArray(StandardCharsets.UTF_8)).use { inbound ->
                    fx.harness.service.transformWithGrantAndCatalog(fx.grant, inbound, "entry.txt", callback).use { outbound ->
                        fx.harness.service.openSession("clean-session").use { session ->
                            "${outbound.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) }}|${session.label()}"
                        }
                    }
                }
            }
        assertEquals("dogfood-granted-fd|dogfood-portal-blob|dogfood-catalog-entry|clean-session", output)
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private fun verifyPortalHostAbortAndQuotaFault(fx: PortalFixture) {
        val epochBeforeAbort = fx.harness.workerEpoch
        val aborting =
            PortalKernelHound.wrapCallback(
                HostEntryCallback::class.java,
                HostEntryCallback { _ -> throw IllegalStateException("dogfood-host-abort") },
            )
        runTwoDomain(fx) {
            assertEquals("dogfood-host-abort", assertThrows<IllegalStateException> { fx.harness.service.swallowCallbackAbort(aborting) }.message)
        }
        assertEquals(epochBeforeAbort, fx.harness.workerEpoch)
        assertEquals(0, fx.harness.activeHandleCount)

        runTwoDomain(fx) {
            fx.harness.injectFault(PortalLoopbackFault.CallbackQuotaExceeded)
            assertThrows<PortalMalformedPayloadException> { fx.harness.service.swallowCallbackAbort(aborting) }
        }
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private fun verifyPortalHandleRestart(fx: PortalFixture) {
        runTwoDomain(fx) {
            val epochBefore = fx.harness.workerEpoch
            val session = fx.harness.service.openSession("restart-victim")
            assertEquals(1, fx.harness.activeHandleCount)
            assertTrue(PortalHandles.isLive(session))
            fx.harness.simulateWorkerRestart()
            assertEquals(epochBefore + 1, fx.harness.workerEpoch)
            assertEquals(0, fx.harness.activeHandleCount)
            assertFalse(PortalHandles.isLive(session))
            assertThrows<PortalStateLostException> { session.label() }
            session.close()
        }
    }

    private fun verifyPortalHostCallbackEioFault(fx: PortalFixture) {
        val eioFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(PortalDogfoodCatalogReader::class.java.name, "readExactFile")))
                .errno(FaultErrno.Standard.EIO)
                .maxInjections(1)
                .build()
        val faultCallback =
            HostEntryCallback { _ ->
                try {
                    PortalDogfoodCatalogReader.readExactFile(fx.catalogItem)
                } catch (ex: IOException) {
                    "io-error:${ex.javaClass.simpleName}"
                }
            }
        val result =
            runTwoDomain(fx) {
                PortalBlob.fromBytes("eio".toByteArray(StandardCharsets.UTF_8)).use { inbound ->
                    val injected =
                        KernelHound.withFaultValue(eioFault) {
                            fx.harness.service.transformWithGrantAndCatalog(fx.grant, inbound, "entry.txt", faultCallback)
                        } ?: error("Expected live Linux seccomp_unotify support for Audit 3 EIO fault")
                    injected.value.use { out ->
                        out.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) } to injected.injected
                    }
                }
            }
        assertTrue("|io-error:" in result.first, "Unexpected EIO output: ${result.first}")
        assertEquals(1, result.second.size)
        val arrival = result.second[0]
        assertEquals(FaultErrno.Standard.EIO, arrival.errno)
        assertEquals("openat", arrival.syscallName)
        assertTrue(!arrival.matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame on EIO arrival: $arrival")
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private data class PortalFixture(
        val harness: PortalLoopbackHarness<DogfoodPortalContract>,
        val grant: Capability.ReadFd,
        val catalogDir: Path,
        val catalogItem: Path,
        val hostSpec: IoBoundarySpec,
    )

    @PortalCallback
    public fun interface HostEntryCallback {
        public fun readEntry(relativePath: String): String
    }

    @PortalHandle
    public interface DogfoodSessionHandle : AutoCloseable {
        public fun label(): String

        public override fun close()
    }

    public interface DogfoodPortalContract {
        public fun transformWithGrantAndCatalog(
            grant: Capability.ReadFd,
            blob: PortalBlob,
            relativePath: String,
            callback: HostEntryCallback,
        ): PortalBlob

        public fun swallowCallbackAbort(callback: HostEntryCallback): String

        public fun openSession(label: String): DogfoodSessionHandle
    }

    private class DogfoodPortalWorkerImpl : DogfoodPortalContract {
        override fun transformWithGrantAndCatalog(
            grant: Capability.ReadFd,
            blob: PortalBlob,
            relativePath: String,
            callback: HostEntryCallback,
        ): PortalBlob {
            val buf = grant.asReadOnlyByteBuffer()
            val grantBytes = ByteArray(buf.remaining()).also(buf::get)
            val blobText = blob.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) }
            return PortalBlob.fromBytes("${grantBytes.toString(StandardCharsets.UTF_8)}|$blobText|${callback.readEntry(relativePath)}".toByteArray(StandardCharsets.UTF_8))
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Catch PortalCallbackAbortedException thrown from loopback callback stub.
        @Suppress("TooGenericExceptionCaught")
        override fun swallowCallbackAbort(callback: HostEntryCallback): String =
            try {
                callback.readEntry("ignored")
                "returned"
            } catch (_: Throwable) {
                "swallowed"
            }

        override fun openSession(label: String): DogfoodSessionHandle =
            object : DogfoodSessionHandle {
                override fun label(): String = label

                override fun close() = Unit
            }
    }
}

private object PortalDogfoodCatalogReader {
    fun readEntry(
        catalogDir: Path,
        relativePath: String,
    ): String {
        val target = catalogDir.resolve(relativePath).normalize()
        require(target.startsWith(catalogDir)) { "Path escapes catalog root: $relativePath" }
        return Files.readString(target)
    }

    fun readExactFile(path: Path): String = Files.readString(path)
}
