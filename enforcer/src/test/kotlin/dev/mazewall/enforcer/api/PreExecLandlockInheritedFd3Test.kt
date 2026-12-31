@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.subprocess.SubprocessLauncher
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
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

internal class PreExecLandlockInheritedFd3Test {
    @Test
    fun `request carries optional inheritedFd3 and startLandlockOnly binds FD 3 with CloseFrom 4`(
        @TempDir tempDir: Path,
    ) {
        val exec = Path.of("/bin/true").takeIf { Files.isRegularFile(it) } ?: return
        val engine = MockNativeEngine()
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
        engine.subprocess.spawnedPid = 9191
        val dup2Pairs = mutableListOf<Pair<Int, Int>>()
        var closeFromLow = -1
        engine.subprocess.onPosixSpawnFileActionsAddDup2 = { _, oldFd, newFd ->
            dup2Pairs += oldFd to newFd
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsAddCloseFromNp = { _, lowFd ->
            closeFromLow = lowFd
            LinuxNative.SyscallResult.Success(0L)
        }
        val inherited = FileDescriptor.acquired(17, FileDescriptorRole.UnixSocket)
        val req =
            PreExecLandlockLaunchRequest(
                command = listOf(exec.toString()),
                workingDir = tempDir,
                readOnlyPaths = emptySet(),
                environment = emptyMap(),
                inheritedFd3 = inherited,
            )
        assertEquals(inherited, req.inheritedFd3)

        val spec =
            ProcessSandboxSpec(
                command = req.command,
                workingDir = req.workingDir,
                readOnlyPaths = req.readOnlyPaths,
                readWritePaths = req.readWritePaths,
                extraExecutables = emptySet(),
                environment = req.environment,
                options =
                    ProcessPolicyOptions(
                        includeSystemLibraries = false,
                        procAccess = ProcAccess.NONE,
                        networkPolicy = ProcessNetworkPolicy.DenyAll,
                        degradedPolicy = ProcessDegradedPolicy.STRICT,
                    ),
                redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, redirectErrorStream = true),
            )
        SubprocessEpollPoller(engine, threadName = "test-inherited-fd3-poller").retireAfter { poller ->
            val outcome =
                SubprocessLauncher.startLandlockOnly(
                    spec = spec,
                    engine = engine,
                    pollerProvider = { poller },
                    isLinux = true,
                    landlockAbiProvider = { 6 },
                    arch = Arch.AMD64,
                    inheritedFd3 = inherited,
                )
            try {
                assertEquals(9191L, outcome.process.pid())
                assertTrue(dup2Pairs.any { it == (17 to 3) }, "Expected dup2(17, 3), got $dup2Pairs")
                assertEquals(4, closeFromLow)
                assertFalse(inherited.isLiveForIo(), "Expected parent to close consumed inheritedFd3")
            } finally {
                outcome.process.destroyForcibly()
                outcome.process.inputStream.close()
                outcome.process.outputStream.close()
                outcome.process.errorStream.close()
            }
        }
    }

    @Test
    fun `startLandlockOnly rejects PreConnectedProxy combined with inheritedFd3`(
        @TempDir tempDir: Path,
    ) {
        val exec = Path.of("/bin/true").takeIf { Files.isRegularFile(it) } ?: return
        val engine = MockNativeEngine()
        val inherited: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(19, FileDescriptorRole.UnixSocket)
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
                        networkPolicy = ProcessNetworkPolicy.PreConnectedProxy.SocketPair,
                        degradedPolicy = ProcessDegradedPolicy.STRICT,
                    ),
                redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, redirectErrorStream = true),
            )
        assertThrows(IllegalArgumentException::class.java) {
            SubprocessLauncher.startLandlockOnly(
                spec = spec,
                engine = engine,
                isLinux = true,
                landlockAbiProvider = { NativeConstants.LANDLOCK_CREATE_RULESET_VERSION.toInt() },
                inheritedFd3 = inherited,
            )
        }
        assertFalse(inherited.isLiveForIo(), "Rollback must close unconsumed inheritedFd3")
    }
}
