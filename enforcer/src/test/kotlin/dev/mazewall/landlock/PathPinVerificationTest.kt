@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.landlock

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyOptions
import dev.mazewall.enforcer.api.ProcessRedirects
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertFailsWith

internal class PathPinVerificationTest {
    @Test
    fun `SubprocessLandlockComposer verifies pinned dev and ino via fstat and fails closed on mismatch or directory`(
        @TempDir tempDir: Path,
    ) {
        val target = Files.writeString(tempDir.resolve("worker.aot"), "aot")
        val realTarget = target.toRealPath()
        val dir = Files.createDirectory(tempDir.resolve("dir")).toRealPath()

        fun specFor(readOnly: Set<Path>): ProcessSandboxSpec =
            ProcessSandboxSpec(
                command = listOf("/bin/true"),
                workingDir = tempDir,
                readOnlyPaths = readOnly,
                readWritePaths = emptySet(),
                extraExecutables = emptySet(),
                environment = emptyMap(),
                options =
                    ProcessPolicyOptions(
                        includeSystemLibraries = false,
                        procAccess = ProcAccess.NONE,
                        networkPolicy = ProcessNetworkPolicy.Unrestricted,
                        degradedPolicy = ProcessDegradedPolicy.STRICT,
                    ),
                redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, true),
            )

        fun mockEngine(
            dev: Long,
            ino: Long,
            mode: Int = NativeConstants.S_IFREG or 0b100_000_000,
            fstatError: Int? = null,
        ): MockNativeEngine =
            MockNativeEngine().apply {
                onSyscall = { nr, _, _, _, _, _, _ ->
                    when (nr) {
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR -> LinuxNative.SyscallResult.Success(10L)
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> LinuxNative.SyscallResult.Success(0L)
                        else -> LinuxNative.SyscallResult.Success(0L)
                    }
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(11L) }
                fileSystem.onClose = { LinuxNative.SyscallResult.Success(0L) }
                fileSystem.onFstat = { _, buf ->
                    if (fstatError != null) {
                        LinuxNative.SyscallResult.Error(fstatError, -1L)
                    } else {
                        buf.writeInt(Layouts.STAT_MODE_OFFSET, mode)
                        buf.writeLong(Layouts.STAT_DEV_OFFSET, dev)
                        buf.writeLong(Layouts.STAT_INO_OFFSET, ino)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
            }

        SubprocessLandlockComposer
            .prepare(
                spec = specFor(setOf(realTarget)),
                executableLinkages = emptyMap(),
                abi = 6,
                native = mockEngine(dev = 42L, ino = 9001L),
                pinnedPaths = mapOf(realTarget to PathPin.Pinned(device = 42L, inode = 9001L)),
            ).retire()

        assertFailsWith<IllegalArgumentException> {
            SubprocessLandlockComposer.prepare(
                spec = specFor(setOf(realTarget)),
                executableLinkages = emptyMap(),
                abi = 6,
                native = mockEngine(dev = 99L, ino = 9001L),
                pinnedPaths = mapOf(realTarget to PathPin.Pinned(device = 42L, inode = 9001L)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            SubprocessLandlockComposer.prepare(
                spec = specFor(setOf(realTarget)),
                executableLinkages = emptyMap(),
                abi = 6,
                native = mockEngine(dev = 42L, ino = 9002L),
                pinnedPaths = mapOf(realTarget to PathPin.Pinned(device = 42L, inode = 9001L)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            SubprocessLandlockComposer.prepare(
                spec = specFor(setOf(dir)),
                executableLinkages = emptyMap(),
                abi = 6,
                native = mockEngine(dev = 42L, ino = 9001L, mode = NativeConstants.S_IFDIR or 0b111_000_000),
                pinnedPaths = mapOf(dir to PathPin.Pinned(device = 42L, inode = 9001L)),
            )
        }
        assertFailsWith<IllegalStateException> {
            SubprocessLandlockComposer.prepare(
                spec = specFor(setOf(realTarget)),
                executableLinkages = emptyMap(),
                abi = 6,
                native = mockEngine(dev = 42L, ino = 9001L, fstatError = NativeConstants.ENOSYS),
                pinnedPaths = mapOf(realTarget to PathPin.Pinned(device = 42L, inode = 9001L)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PreExecLandlockLauncher.start(
                PreExecLandlockLaunchRequest(
                    command = listOf("/bin/true"),
                    workingDir = tempDir,
                    readOnlyPaths = setOf(realTarget),
                    environment = emptyMap(),
                    pinnedReadOnlyPaths =
                        mapOf(
                            target to PathPin.Pinned(device = 1L, inode = 10L),
                            realTarget to PathPin.Pinned(device = 2L, inode = 20L),
                        ),
                ),
            )
        }
    }
}
