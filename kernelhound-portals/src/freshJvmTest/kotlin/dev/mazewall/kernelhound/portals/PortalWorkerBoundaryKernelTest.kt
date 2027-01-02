@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.portals

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

@NeedsFreshJvm
class PortalWorkerBoundaryKernelTest : BaseIntegrationTest() {
    @Test
    fun `PortalLoopbackHarness clean capability read passes and rogue hosts or ambient sibling reads fail closed even when IOException is swallowed`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "portalWorkerBoundaryBody")
    }

    fun portalWorkerBoundaryBody() {
        val dir = Files.createTempDirectory("mazewall-portal-boundary-")
        val grantedFile = dir.resolve("granted.txt")
        val ambientSibling = dir.resolve("ambient-sibling.txt")
        Files.writeString(grantedFile, "trusted-capability-payload")
        Files.writeString(ambientSibling, "ungranted-sibling-secret")
        try {
            PortalLoopbackHarness.open(WorkerContract::class.java, WorkerImpl()).use { harness ->
                harness.openReadOnly(grantedFile).use { grant ->
                    val clean =
                        PortalKernelHound.assertWorkerIoBoundaryValue(
                            harness = harness,
                            grantedCapabilities = listOf(grant),
                            configure = { it.orphanWindow(Duration.ZERO) },
                        ) {
                            harness.service.cleanRead(grant)
                        }
                    assertEquals("trusted-capability-payload", clean)

                    val hostsErr =
                        assertThrows<MazewallAssertionError> {
                            PortalKernelHound.assertWorkerIoBoundary(
                                harness = harness,
                                grantedCapabilities = listOf(grant),
                                configure = { it.orphanWindow(Duration.ZERO) },
                            ) {
                                harness.service.rogueHosts(grant)
                            }
                        }
                    assertTrue(
                        hostsErr.violations.any { it.rule == ViolationRule.FORBID_DNS_LOOKUP },
                        "Expected FORBID_DNS_LOOKUP for swallowed /etc/hosts read, got: ${hostsErr.message}",
                    )

                    val siblingErr =
                        assertThrows<MazewallAssertionError> {
                            PortalKernelHound.assertWorkerIoBoundary(
                                harness = harness,
                                grantedCapabilities = listOf(grant),
                                configure = { it.orphanWindow(Duration.ZERO) },
                            ) {
                                harness.service.rogueSibling(grant, ambientSibling.toString())
                            }
                        }
                    assertTrue(
                        siblingErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                        "Expected FORBID_DISK_IO for swallowed ambient sibling read, got: ${siblingErr.message}",
                    )
                }
            }
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(ambientSibling)
            Files.deleteIfExists(grantedFile)
            Files.deleteIfExists(dir)
        }
    }

    public interface WorkerContract {
        public fun cleanRead(grant: Capability.ReadFd): String

        public fun rogueHosts(grant: Capability.ReadFd): String

        public fun rogueSibling(
            grant: Capability.ReadFd,
            siblingPath: String,
        ): String
    }

    private class WorkerImpl : WorkerContract {
        override fun cleanRead(grant: Capability.ReadFd): String = readBufferText(grant)

        override fun rogueHosts(grant: Capability.ReadFd): String {
            val payload = readBufferText(grant)
            try {
                Files.readString(Path.of("/etc/hosts"))
            } catch (_: IOException) {
                // Intentionally swallowed to prove kernel enforcement still catches the read.
            }
            return payload
        }

        override fun rogueSibling(
            grant: Capability.ReadFd,
            siblingPath: String,
        ): String {
            val payload = readBufferText(grant)
            try {
                Files.readString(Path.of(siblingPath))
            } catch (_: IOException) {
                // Intentionally swallowed to prove kernel enforcement still catches the read.
            }
            return payload
        }

        private fun readBufferText(grant: Capability.ReadFd): String {
            val buf = grant.asReadOnlyByteBuffer()
            val bytes = ByteArray(buf.remaining())
            buf.get(bytes)
            return String(bytes, StandardCharsets.UTF_8)
        }
    }
}
