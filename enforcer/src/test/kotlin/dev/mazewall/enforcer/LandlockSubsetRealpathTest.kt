package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import kotlin.test.assertFailsWith

/**
 * Regression tests for issue-20260823-135558: the Landlock nested-install subset check must
 * compare realpath-resolved sets (Landlock binds rules to dentries), and must fail closed when
 * permissions would expand.
 */
class LandlockSubsetRealpathTest {
    @TempDir
    lateinit var tempDir: java.nio.file.Path

    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    private fun installMockEnvironment() {
        val mockPlatform = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun getLandlockAbiVersion(): Int = 5

            override fun getLandlockCapability(): dev.mazewall.enforcer.api.KernelCapability<Int> =
                dev.mazewall.enforcer.api.KernelCapability
                .Available(5)

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
        }
        Platform.setProvider(mockPlatform)
        val mockProcess = object : dev.mazewall.enforcer.api.MockNativeProcess() {
            override fun prctl(command: dev.mazewall.platform.syscall.PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (command is dev.mazewall.platform.syscall.PrctlCommand.GetSeccomp) {
                    return LinuxNative.SyscallResult.Success(2L)
                }
                return super.prctl(command)
            }
        }
        val mockFs =
            dev.mazewall.enforcer.api.MockNativeFileSystem().apply {
                onFstat = { _, buf ->
                    buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFDIR)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        LinuxNative.setEngine(MockNativeEngine(fileSystem = mockFs, process = mockProcess))
    }

    @Test
    fun `nested install via symlinked spelling of same directory is accepted`() {
        installMockEnvironment()
        val realDir = Files.createDirectories(tempDir.resolve("real"))
        val link = tempDir.resolve("link")
        Files.createSymbolicLink(link, realDir)

        ContainedExecutors.installOnCurrentThread(
            WorkerPolicyBuilder.denyList().allowFsRead(realDir.toString()).build(),
        )

        // Same dentry spelled through the symlink: must NOT be treated as permission expansion.
        val nested =
            ContainedExecutors.installOnCurrentThread(
                WorkerPolicyBuilder.denyList().allowFsRead(link.toString()).build(),
            )
        kotlin.test.assertTrue(nested.landlockApplied)
    }

    @Test
    fun `nested install expanding read scope is rejected`() {
        installMockEnvironment()
        val allowed = Files.createDirectories(tempDir.resolve("allowed"))

        ContainedExecutors.installOnCurrentThread(
            WorkerPolicyBuilder.denyList().allowFsRead(allowed.toString()).build(),
        )

        val expansion = assertFailsWith<IllegalStateException> {
            ContainedExecutors.installOnCurrentThread(
                WorkerPolicyBuilder.denyList().allowFsRead(tempDir.toString()).build(),
            )
        }
        assert(expansion.message!!.contains("Cannot expand"))
    }
}
