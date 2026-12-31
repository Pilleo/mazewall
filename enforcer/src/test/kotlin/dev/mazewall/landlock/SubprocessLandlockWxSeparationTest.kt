@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.landlock

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyOptions
import dev.mazewall.enforcer.api.ProcessRedirects
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.PortalWorkerSeccompComposer
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SubprocessLandlockWxSeparationTest {
    @Test
    fun `execute grant applies only to pinned readExecutePaths and never to writable EphemeralDir`(
        @TempDir tempDir: Path,
    ) {
        val scratchDir = Files.createDirectory(tempDir.resolve("scratch"))
        val nativeDir = Files.createDirectory(tempDir.resolve("native-0500"))
        val soFile = Files.write(nativeDir.resolve("libdemo.so"), byteArrayOf(1, 2, 3, 4))
        val pin = PathPin.Pinned(device = 42L, inode = 99L)
        val spec = testSpec(tempDir, readWritePaths = setOf(scratchDir))

        val grants =
            SubprocessLandlockComposer.collectPathGrants(
                spec = spec,
                executableLinkages = emptyMap(),
                abi = 6,
                pinnedPaths = mapOf(soFile.toRealPath() to pin),
                readExecutePaths = setOf(nativeDir, soFile),
            )

        val scratchGrant = assertNotNull(grants[scratchDir.toRealPath()])
        assertEquals(0L, scratchGrant.fileAccess and Landlock.LANDLOCK_ACCESS_FS_EXECUTE)
        assertEquals(0L, scratchGrant.dirAccess and Landlock.LANDLOCK_ACCESS_FS_EXECUTE)

        val nativeDirGrant = assertNotNull(grants[nativeDir.toRealPath()])
        assertTrue((nativeDirGrant.dirAccess and Landlock.LANDLOCK_ACCESS_FS_EXECUTE) != 0L)
        assertEquals(0L, nativeDirGrant.dirAccess and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE)

        val soGrant = assertNotNull(grants[soFile.toRealPath()])
        assertTrue((soGrant.fileAccess and Landlock.LANDLOCK_ACCESS_FS_EXECUTE) != 0L)
        assertEquals(0L, soGrant.fileAccess and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE)
        assertEquals(pin, soGrant.pin)
    }

    @Test
    fun `rejects W^X overlap and symlink in readExecutePaths`(
        @TempDir tempDir: Path,
    ) {
        val scratchDir = Files.createDirectory(tempDir.resolve("scratch"))
        val nested = Files.createDirectory(scratchDir.resolve("nested"))
        val spec = testSpec(tempDir, readWritePaths = setOf(scratchDir))

        assertFailsWith<IllegalArgumentException> {
            SubprocessLandlockComposer.collectPathGrants(
                spec = spec,
                executableLinkages = emptyMap(),
                abi = 6,
                readExecutePaths = setOf(nested),
            )
        }

        val realFile = Files.write(tempDir.resolve("real.so"), byteArrayOf(1))
        val link = Files.createSymbolicLink(tempDir.resolve("link.so"), realFile)
        assertFailsWith<IllegalArgumentException> {
            SubprocessLandlockComposer.collectPathGrants(
                spec = spec,
                executableLinkages = emptyMap(),
                abi = 6,
                readExecutePaths = setOf(link),
            )
        }
    }

    @Test
    fun `PortalWorkerSeccompComposer with allowMmapExec false compiles strict W^X filter`() {
        val strict =
            PortalWorkerSeccompComposer.compile(
                arch = Arch.current(),
                selfPid = 1234,
                allowScratchFsWrites = false,
                allowMmapExec = false,
            )
        val permissive =
            PortalWorkerSeccompComposer.compile(
                arch = Arch.current(),
                selfPid = 1234,
                allowScratchFsWrites = false,
                allowMmapExec = true,
            )
        assertTrue(
            strict.instructions.size > permissive.instructions.size,
            "allowMmapExec=false must emit additional W^X BPF instructions",
        )
    }

    private fun testSpec(
        workingDir: Path,
        readWritePaths: Set<Path>,
    ): ProcessSandboxSpec =
        ProcessSandboxSpec(
            command = listOf("/bin/true"),
            workingDir = workingDir,
            readOnlyPaths = emptySet(),
            readWritePaths = readWritePaths,
            extraExecutables = emptySet(),
            environment = emptyMap(),
            options =
                ProcessPolicyOptions(
                    includeSystemLibraries = false,
                    procAccess = ProcAccess.NONE,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ),
            redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, redirectErrorStream = true),
        )
}
