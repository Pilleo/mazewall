@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.subprocess.SubprocessLauncher
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path

internal class PreExecLandlockLauncherTest {
    @Test
    fun `request validates non-empty command and preserves exact environment`() {
        val empty =
            assertThrows(IllegalArgumentException::class.java) {
                PreExecLandlockLaunchRequest(
                    command = emptyList(),
                    workingDir = Path.of("/tmp"),
                    readOnlyPaths = emptySet(),
                    environment = emptyMap(),
                )
            }
        assertTrue(empty.message.orEmpty().contains("empty"))

        val req =
            PreExecLandlockLaunchRequest(
                command = listOf("/bin/true"),
                workingDir = Path.of("/tmp"),
                readOnlyPaths = setOf(Path.of("/tmp")),
                environment = emptyMap(),
            )
        assertTrue(req.environment.isEmpty())
        assertTrue(req.readWritePaths.isEmpty())

        val rwReq =
            PreExecLandlockLaunchRequest(
                command = listOf("/bin/true"),
                workingDir = Path.of("/tmp"),
                readOnlyPaths = emptySet(),
                environment = emptyMap(),
                readWritePaths = setOf(Path.of("/tmp")),
            )
        assertEquals(setOf(Path.of("/tmp")), rwReq.readWritePaths)
        assertThrows(IllegalArgumentException::class.java) {
            PreExecLandlockLauncher.start(
                PreExecLandlockLaunchRequest(
                    command = listOf("/bin/true"),
                    workingDir = Path.of("/tmp"),
                    readOnlyPaths = emptySet(),
                    environment = emptyMap(),
                    readWritePaths = setOf(Path.of("/")),
                ),
            )
        }
    }

    @Test
    fun `startLandlockOnly rejects non-Linux ABI 0 and supports CloseRangeUnshare fallback without seccomp`() {
        val spec =
            ProcessSandboxSpec(
                command = listOf("/bin/true"),
                workingDir = Path.of("/tmp"),
                readOnlyPaths = emptySet(),
                readWritePaths = emptySet(),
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
        val engine = MockNativeEngine()
        assertThrows(UnsupportedPlatformException::class.java) {
            SubprocessLauncher.startLandlockOnly(spec, engine = engine, isLinux = false, landlockAbiProvider = { 6 })
        }
        assertThrows(UnsupportedKernelFeatureException::class.java) {
            SubprocessLauncher.startLandlockOnly(spec, engine = engine, isLinux = true, landlockAbiProvider = { 0 })
        }
        engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = true)
        assertThrows(UnsupportedKernelFeatureException::class.java) {
            SubprocessLauncher.startLandlockOnly(spec, engine = engine, isLinux = true, landlockAbiProvider = { 6 })
        }
    }

    @Test
    fun `startLandlockOnly spawns with Landlock only and exact env when close_range unshare fallback is used`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = Files.write(tempDir.resolve("worker"), byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        // Keep a static ELF-like header only for ElfInterpreterParser? Actually reuse an existing binary or test via MockNativeEngine.
        val engine = MockNativeEngine()
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
        engine.subprocess.spawnedPid = 8181
        var closeRangeSeen = false
        var seccompSeen = false
        engine.subprocess.onCloseRange = { first, _, flags ->
            closeRangeSeen = first == 3 && flags == (NativeConstants.CLOSE_RANGE_UNSHARE or NativeConstants.CLOSE_RANGE_CLOEXEC)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == Arch.AMD64.seccompSyscallNumber.toLong()) seccompSeen = true
            LinuxNative.SyscallResult.Success(0L)
        }
        // Static Elf64 header isn't needed if we test against /bin/true when available
        val exec = Path.of("/bin/true").takeIf { Files.isRegularFile(it) } ?: fakeExec
        if (exec === fakeExec) return // Skip ELF parser test on non-Linux without /bin/true
        val spec =
            ProcessSandboxSpec(
                command = listOf(exec.toString()),
                workingDir = tempDir,
                readOnlyPaths = emptySet(),
                readWritePaths = emptySet(),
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
        // Use abi=5 so signalScopedByLandlock=false is covered, without touching real /dev devices in MockNativeEngine:
        dev.mazewall.platform.subprocess.SubprocessEpollPoller(engine, threadName = "test-preexec-poller").retireAfter { poller ->
            val outcome =
                SubprocessLauncher.startLandlockOnly(
                    spec = spec,
                    engine = engine,
                    pollerProvider = { poller },
                    isLinux = true,
                    landlockAbiProvider = { 5 },
                    arch = Arch.AMD64,
                )
            try {
                assertEquals(8181L, outcome.process.pid())
                assertEquals(5, outcome.landlockAbi)
                assertFalse(outcome.signalScopedByLandlock)
                assertTrue(closeRangeSeen)
                assertFalse(seccompSeen)
            } finally {
                outcome.process.destroyForcibly()
                outcome.process.inputStream.close()
                outcome.process.outputStream.close()
                outcome.process.errorStream.close()
            }
        }
    }
}
