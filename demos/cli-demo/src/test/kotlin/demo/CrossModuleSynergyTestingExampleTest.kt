@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.kernelhound.api.PortalKernelHound
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CrossModuleSynergyTestingExampleTest {
    @Test
    fun `synergy boundary specs enable expected descendant, leak, and host-callback rules`(
        @TempDir tempDir: Path,
    ) {
        val workspaceDir = Files.createDirectory(tempDir.resolve("workspace"))
        val catalogDir = Files.createDirectory(tempDir.resolve("catalog"))

        val cancelSpec = buildSynergyCancelIoSpec("unit-cancel")
        assertTrue(cancelSpec.forbidFdLeaks)
        assertFalse(cancelSpec.forbidExternalNetwork)
        assertFalse(cancelSpec.forbidDiskIo)

        val readSpec = buildSynergyDescendantReadSpec(workspaceDir)
        assertTrue(readSpec.forbidDiskIo)
        assertTrue(readSpec.inspectDescendantProcesses)
        assertTrue(readSpec.ignoreDescendantSystemRuntimeReads)
        assertEquals(setOf(workspaceDir.toRealPath().toString()), readSpec.allowedReadOnlyPathPrefixes)

        val orphanSpec = buildSynergyOrphanSpec()
        assertTrue(orphanSpec.inspectDescendantProcesses)
        assertTrue(orphanSpec.forbidOrphanedSubprocesses)

        val hostSpec = buildSynergyHostCallbackSpec(catalogDir)
        assertTrue(hostSpec.forbidDiskIo)
        assertFalse(hostSpec.forbidDiskWritesOnly)
        assertTrue(hostSpec.forbidExternalNetwork)
        assertTrue(hostSpec.forbidDnsLookups)
        assertTrue(hostSpec.forbidProcessExec)
        assertFalse(hostSpec.allowIoUring)
        assertFalse(hostSpec.allowFileBackedMmap)
        assertEquals(setOf(catalogDir.toRealPath().toString()), hostSpec.allowedReadOnlyPathPrefixes)
    }

    @Test
    fun `connect matchers validate ports and stack filters without installing seccomp`() {
        val connectFromStack = SyscallMatchers.connectFromStack("demo.CrossModuleSynergyTestingExample", "connect", 5432)
        val connectToPort = SyscallMatchers.connectToPort(5432)
        assertTrue(connectFromStack != connectToPort)
        assertFailsWith<IllegalArgumentException> { SyscallMatchers.connectFromStack("   ") }
        assertFailsWith<IllegalArgumentException> { SyscallMatchers.connectToPort(0) }
    }

    @Test
    fun `PortalKernelHound wrapCallback and loopback fixture work without installing seccomp`(
        @TempDir tempDir: Path,
    ) {
        val granted = tempDir.resolve("granted.txt")
        Files.writeString(granted, "unit-grant", StandardCharsets.UTF_8)
        val wrapped =
            PortalKernelHound.wrapCallback(
                SynergyCatalogCallback::class.java,
                SynergyCatalogCallback { rel -> "entry:$rel" },
            )
        assertEquals("entry:item.txt", wrapped.readEntry("item.txt"))
        assertFailsWith<IllegalArgumentException> {
            PortalKernelHound.wrapCallback(String::class.java, "not-an-interface")
        }
        PortalLoopbackHarness.open(SynergyPortalContract::class.java, SynergyPortalWorker()).use { harness ->
            harness.openReadOnly(granted).use { grant ->
                assertEquals("unit-grant|entry:item.txt", harness.service.processWithCatalog(grant, "item.txt", wrapped))
            }
            harness.service.openSession("ok").use { session ->
                assertEquals("ok", session.label())
            }
        }
        assertTrue(ViolationRule.ORPHANED_SUBPROCESS != ViolationRule.UNCLOSED_PORTAL_HANDLE)
    }
}
