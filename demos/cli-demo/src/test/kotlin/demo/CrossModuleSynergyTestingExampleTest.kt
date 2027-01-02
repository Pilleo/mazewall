@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.portal.testing.PortalLoopbackHarness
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
        assertTrue(cancelSpec.networkPolicy is NetworkPolicy.Unrestricted)
        assertTrue(cancelSpec.diskPolicy is DiskPolicy.Unrestricted)

        val readSpec = buildSynergyDescendantReadSpec(workspaceDir)
        val readDisk = readSpec.diskPolicy as DiskPolicy.Forbidden
        val readDesc = readSpec.descendantPolicy as DescendantPolicy.InspectDescendants
        assertTrue(readDesc.ignoreSystemRuntimeReads)
        assertEquals(setOf(workspaceDir.toRealPath().toString()), readDisk.allowedReadOnlyPathPrefixes)

        val orphanSpec = buildSynergyOrphanSpec()
        val orphanDesc = orphanSpec.descendantPolicy as DescendantPolicy.InspectDescendants
        assertTrue(orphanDesc.forbidOrphanedSubprocesses)

        val hostSpec = buildSynergyHostCallbackSpec(catalogDir)
        val hostDisk = hostSpec.diskPolicy as DiskPolicy.Forbidden
        val hostNet = hostSpec.networkPolicy as NetworkPolicy.Restricted
        assertTrue(hostNet.forbidExternalTcp)
        assertTrue(hostNet.forbidDns)
        assertEquals(DescendantPolicy.ForbidExec, hostSpec.descendantPolicy)
        assertFalse(hostSpec.allowIoUring)
        assertFalse(hostDisk.allowFileBackedMmap)
        assertEquals(setOf(catalogDir.toRealPath().toString()), hostDisk.allowedReadOnlyPathPrefixes)
    }

    @Test
    fun `connect matchers validate ports and stack filters without installing seccomp`() {
        val connectFromStack =
            SyscallMatcher.on(
                SyscallTarget.Connect(5432),
                StackFrameFilter.Matching.of("demo.CrossModuleSynergyTestingExample", "connect"),
            )
        val connectToPort = SyscallMatcher.on(SyscallTarget.Connect(5432))
        assertTrue(connectFromStack != connectToPort)
        assertFailsWith<IllegalArgumentException> { StackFrameFilter.Matching.of("   ") }
        assertFailsWith<IllegalArgumentException> { SyscallTarget.Connect(0) }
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
