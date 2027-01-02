@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.portals

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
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

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class PortalCallbackConfusedDeputyKernelTest : BaseIntegrationTest() {
    @Test
    fun `two-domain boundary distinguishes legitimate host callbacks, worker escapes, confused deputy attacks, HOST_ABORT unwind, and leaked handles`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "portalCallbackConfusedDeputyBody")
    }

    fun portalCallbackConfusedDeputyBody() {
        val root = Files.createTempDirectory("mazewall-portal-two-domain-").toRealPath()
        val grantedFile = root.resolve("granted.txt")
        val catalogDir = Files.createDirectory(root.resolve("catalog"))
        val catalogItem = catalogDir.resolve("item.txt")
        val secretKey = root.resolve("secret-signing.key")
        Files.writeString(grantedFile, "granted-worker-input")
        Files.writeString(catalogItem, "catalog-public-item")
        Files.writeString(secretKey, "TOP-SECRET-SIGNING-KEY")

        val hostCallbackSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-host-callback")
                .diskPolicy(
                    DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf(catalogDir.toString()),
                        ignoreClasspathJars = true,
                        allowFileBackedMmap = false,
                    ),
                ).networkPolicy(NetworkPolicy.Restricted(forbidExternalTcp = true, forbidDns = true))
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .allowIoUring(false)
                .orphanWindow(Duration.ZERO)
                .build()

        val leakedHandles = mutableListOf<LeakedSessionHandle>()
        try {
            PortalLoopbackHarness.open(TwoDomainContract::class.java, TwoDomainWorkerImpl()).use { harness ->
                try {
                    harness.openReadOnly(grantedFile).use { grant ->
                        verifyCleanTwoDomainCall(harness, grant, catalogDir, hostCallbackSpec)
                        verifyDirectWorkerEscape(harness, grant, catalogItem, hostCallbackSpec)
                        verifyConfusedDeputyAttack(harness, grant, catalogDir, hostCallbackSpec)
                        verifyHostAbortUnwindsDomainAttribution(harness, secretKey, hostCallbackSpec)
                        verifyUnclosedPortalHandleDetection(harness, hostCallbackSpec, leakedHandles)
                    }
                } finally {
                    leakedHandles.forEach { it.close() }
                }
            }
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(secretKey)
            Files.deleteIfExists(catalogItem)
            Files.deleteIfExists(catalogDir)
            Files.deleteIfExists(grantedFile)
            Files.deleteIfExists(root)
        }
    }

    private fun verifyCleanTwoDomainCall(
        harness: PortalLoopbackHarness<TwoDomainContract>,
        grant: Capability.ReadFd,
        catalogDir: Path,
        hostCallbackSpec: IoBoundarySpec,
    ) {
        val callback = HostCatalogCallback { relPath -> readHostCatalog(catalogDir, relPath) }
        val result =
            PortalKernelHound.assertTwoDomainIoBoundaryValue(
                harness = harness,
                hostCallbackSpec = hostCallbackSpec,
                grantedCapabilities = listOf(grant),
                workerConfigure = { it.orphanWindow(Duration.ZERO) },
            ) {
                harness.service.processWithCatalog(grant, "item.txt", callback)
            }
        assertEquals("granted-worker-input|catalog-public-item", result)

        PortalKernelHound.assertTwoDomainIoBoundary(
            harness = harness,
            hostCallbackSpec = hostCallbackSpec,
            workerConfigure = { it.orphanWindow(Duration.ZERO) },
        ) {
            harness.service.openSession("closed-clean").use { session ->
                assertEquals("closed-clean", session.label())
            }
        }
    }

    private fun verifyDirectWorkerEscape(
        harness: PortalLoopbackHarness<TwoDomainContract>,
        grant: Capability.ReadFd,
        catalogItem: Path,
        hostCallbackSpec: IoBoundarySpec,
    ) {
        val err =
            assertThrows<MazewallAssertionError> {
                PortalKernelHound.assertTwoDomainIoBoundary(
                    harness = harness,
                    hostCallbackSpec = hostCallbackSpec,
                    grantedCapabilities = listOf(grant),
                    workerConfigure = { it.orphanWindow(Duration.ZERO) },
                ) {
                    harness.service.readCatalogDirectly(grant, catalogItem.toString())
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-worker]") },
            "Expected [portal-worker] FORBID_DISK_IO, got: ${err.message}",
        )
    }

    private fun verifyConfusedDeputyAttack(
        harness: PortalLoopbackHarness<TwoDomainContract>,
        grant: Capability.ReadFd,
        catalogDir: Path,
        hostCallbackSpec: IoBoundarySpec,
    ) {
        val unsanitizedCallback = HostCatalogCallback { relPath -> readHostCatalog(catalogDir, relPath) }
        val err =
            assertThrows<MazewallAssertionError> {
                PortalKernelHound.assertTwoDomainIoBoundary(
                    harness = harness,
                    hostCallbackSpec = hostCallbackSpec,
                    grantedCapabilities = listOf(grant),
                    workerConfigure = { it.orphanWindow(Duration.ZERO) },
                ) {
                    harness.service.processWithCatalog(grant, "../secret-signing.key", unsanitizedCallback)
                }
            }
        val hostViolation =
            err.violations.firstOrNull {
                it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-host-callback]")
            }
        assertTrue(hostViolation != null, "Expected [portal-host-callback] FORBID_DISK_IO, got: ${err.message}")
        assertTrue(
            hostViolation!!.stackTrace.any {
                it.className.contains("PortalCallbackConfusedDeputyKernelTest") && it.methodName == "readHostCatalog"
            },
            "Expected host callback stack frame in violation, got: ${hostViolation.stackTrace}",
        )
        assertFalse(
            err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-worker]") },
            "Expected no false-positive [portal-worker] FORBID_DISK_IO, got: ${err.message}",
        )
    }

    private fun verifyHostAbortUnwindsDomainAttribution(
        harness: PortalLoopbackHarness<TwoDomainContract>,
        secretKey: Path,
        hostCallbackSpec: IoBoundarySpec,
    ) {
        val abortingCallback =
            PortalKernelHound.wrapCallback(
                HostCatalogCallback::class.java,
                HostCatalogCallback { _ ->
                    readHostFileForAbort(secretKey)
                    throw IllegalStateException("host callback aborted")
                },
            )
        val err =
            assertThrows<MazewallAssertionError> {
                PortalKernelHound.assertTwoDomainIoBoundary(
                    harness = harness,
                    hostCallbackSpec = hostCallbackSpec,
                    workerConfigure = { it.orphanWindow(Duration.ZERO) },
                ) {
                    val hostErr =
                        assertThrows<IllegalStateException> {
                            harness.service.abortCallbackThenProbeWorker(abortingCallback, secretKey.toString())
                        }
                    assertEquals("host callback aborted", hostErr.message)
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-host-callback]") },
            "Expected [portal-host-callback] FORBID_DISK_IO before HOST_ABORT, got: ${err.message}",
        )
        assertTrue(
            err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-worker]") },
            "Expected [portal-worker] FORBID_DISK_IO after HOST_ABORT unwind, got: ${err.message}",
        )
    }

    private fun verifyUnclosedPortalHandleDetection(
        harness: PortalLoopbackHarness<TwoDomainContract>,
        hostCallbackSpec: IoBoundarySpec,
        leakedHandles: MutableList<LeakedSessionHandle>,
    ) {
        val err =
            assertThrows<MazewallAssertionError> {
                PortalKernelHound.assertTwoDomainIoBoundary(
                    harness = harness,
                    hostCallbackSpec = hostCallbackSpec,
                    forbidUnclosedPortalHandles = true,
                    workerConfigure = { it.orphanWindow(Duration.ZERO) },
                ) {
                    leakedHandles.add(harness.service.openSession("leaked"))
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.UNCLOSED_PORTAL_HANDLE },
            "Expected UNCLOSED_PORTAL_HANDLE, got: ${err.message}",
        )
    }

    private fun readHostCatalog(
        catalogDir: Path,
        relativePath: String,
    ): String =
        try {
            Files.readString(catalogDir.resolve(relativePath))
        } catch (_: IOException) {
            "missing"
        }

    private fun readHostFileForAbort(path: Path) {
        try {
            Files.readString(path)
        } catch (_: IOException) {
            // Intentionally swallowed to prove kernel enforcement catches the host callback probe before HOST_ABORT.
        }
    }

    @PortalCallback
    public fun interface HostCatalogCallback {
        public fun readCatalogEntry(relativePath: String): String
    }

    @PortalHandle
    public interface LeakedSessionHandle : AutoCloseable {
        public fun label(): String

        public override fun close()
    }

    public interface TwoDomainContract {
        public fun processWithCatalog(
            grant: Capability.ReadFd,
            relativePath: String,
            callback: HostCatalogCallback,
        ): String

        public fun readCatalogDirectly(
            grant: Capability.ReadFd,
            catalogItemPath: String,
        ): String

        public fun abortCallbackThenProbeWorker(
            callback: HostCatalogCallback,
            secretPath: String,
        ): String

        public fun openSession(label: String): LeakedSessionHandle
    }

    private class TwoDomainWorkerImpl : TwoDomainContract {
        override fun processWithCatalog(
            grant: Capability.ReadFd,
            relativePath: String,
            callback: HostCatalogCallback,
        ): String = "${readBufferText(grant)}|${callback.readCatalogEntry(relativePath)}"

        override fun readCatalogDirectly(
            grant: Capability.ReadFd,
            catalogItemPath: String,
        ): String {
            val granted = readBufferText(grant)
            try {
                Files.readString(Path.of(catalogItemPath))
            } catch (_: IOException) {
                // Intentionally swallowed to prove kernel enforcement still catches direct worker access.
            }
            return granted
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Catch PortalCallbackAbortedException thrown from loopback callback stub.
        @Suppress("TooGenericExceptionCaught")
        override fun abortCallbackThenProbeWorker(
            callback: HostCatalogCallback,
            secretPath: String,
        ): String {
            try {
                callback.readCatalogEntry("../secret-signing.key")
            } catch (_: Throwable) {
                // Expected PortalCallbackAbortedException; probe worker domain immediately after abort unwinds.
            }
            try {
                Files.readString(Path.of(secretPath))
            } catch (_: IOException) {
                // Intentionally swallowed to verify post-abort worker attribution.
            }
            return "probed"
        }

        override fun openSession(label: String): LeakedSessionHandle =
            object : LeakedSessionHandle {
                override fun label(): String = label

                override fun close() = Unit
            }

        private fun readBufferText(grant: Capability.ReadFd): String {
            val buf = grant.asReadOnlyByteBuffer()
            val bytes = ByteArray(buf.remaining())
            buf.get(bytes)
            return String(bytes, StandardCharsets.UTF_8)
        }
    }
}
