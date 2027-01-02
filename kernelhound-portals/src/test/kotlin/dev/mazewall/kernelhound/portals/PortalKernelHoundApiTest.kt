@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.portals

import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.RegularFileIdentity
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class PortalKernelHoundApiTest {
    @FunctionalInterface
    fun interface CallbackContract {
        fun lookup(key: String): String
    }

    interface WorkerContract {
        fun readGrant(grant: Capability.ReadFd): String
    }

    class WorkerImpl : WorkerContract {
        override fun readGrant(grant: Capability.ReadFd): String =
            grant.borrow { fd ->
                "fd-open"
            }
    }

    @Test
    fun `descriptorIdentity and workerBoundarySpec enforce Policy ADTs and reject closed grants and invalid scratch dirs`(
        @TempDir tempDir: Path,
    ) {
        val grantedFile = tempDir.resolve("granted.txt")
        Files.writeString(grantedFile, "payload", StandardCharsets.UTF_8)
        val scratchDir = Files.createDirectory(tempDir.resolve("scratch"))
        val regularFile = tempDir.resolve("not-a-dir.txt")
        Files.writeString(regularFile, "x", StandardCharsets.UTF_8)
        val missingDir = tempDir.resolve("missing")
        val symlinkDir = tempDir.resolve("link-to-scratch")
        Files.createSymbolicLink(symlinkDir, scratchDir)
        val danglingLink = tempDir.resolve("dangling")
        Files.createSymbolicLink(danglingLink, tempDir.resolve("absent"))

        PortalLoopbackHarness.open(WorkerContract::class.java, WorkerImpl()).use { harness ->
            val closedGrant = harness.openReadOnly(grantedFile)
            val expectedId: RegularFileIdentity = closedGrant.use { PortalKernelHound.descriptorIdentity(it) }
            assertTrue(expectedId.device != 0L || expectedId.inode != 0L)

            harness.openReadOnly(grantedFile).use { liveGrant ->
                val spec = PortalKernelHound.workerBoundarySpec(grantedCapabilities = listOf(liveGrant), allowScratchDir = scratchDir)
                assertEquals(NetworkPolicy.denyAll(), spec.networkPolicy)
                assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
                assertTrue(spec.forbidNativeLibraryLoads)
                assertTrue(spec.forbidFdLeaks)
                assertFalse(spec.allowIoUring)
                val disk = spec.diskPolicy as DiskPolicy.Forbidden
                assertFalse(disk.allowFileBackedMmap)
                assertTrue(disk.ignoreClasspathJars)
                assertEquals(setOf(expectedId), disk.allowedGrantedDescriptors)
                assertTrue(scratchDir.toRealPath().toString() in disk.allowedReadWritePathPrefixes)
            }

            assertThrows(RuntimeException::class.java) { PortalKernelHound.descriptorIdentity(closedGrant) }
            assertThrows(RuntimeException::class.java) { PortalKernelHound.workerBoundarySpec(grantedCapabilities = listOf(closedGrant)) }
            assertThrows(IllegalArgumentException::class.java) { PortalKernelHound.workerBoundarySpec(allowScratchDir = missingDir) }
            assertThrows(IllegalArgumentException::class.java) { PortalKernelHound.workerBoundarySpec(allowScratchDir = regularFile) }
            assertThrows(IllegalArgumentException::class.java) { PortalKernelHound.workerBoundarySpec(allowScratchDir = symlinkDir) }
            assertThrows(IllegalArgumentException::class.java) { PortalKernelHound.workerBoundarySpec(allowScratchDir = danglingLink) }
            assertThrows(IllegalArgumentException::class.java) { PortalKernelHound.workerBoundarySpec(allowScratchDir = Path.of("/")) }
        }
    }

    @Test
    fun `wrapCallback proxies interface methods and rejects non-interface classes`() {
        val wrapped =
            PortalKernelHound.wrapCallback(
                CallbackContract::class.java,
                CallbackContract { key -> "value:$key" },
            )
        assertEquals("value:abc", wrapped.lookup("abc"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalKernelHound.wrapCallback(String::class.java, "not-an-interface")
        }
    }
}
