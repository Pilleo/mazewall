package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.KernelCapability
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
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class FilterInstallationFailureTest {
    @AfterEach
    fun tearDown() {
        System.clearProperty("dev.mazewall.fallback")
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @Test
    fun `failed installation records engine progress without inventing policy installation`() {
        val mockPlatform = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun getLandlockAbiVersion(): Int = 5

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(5)

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
        }
        Platform.setProvider(mockPlatform)

        val mockEngine = MockNativeEngine(
            fileSystem = dev.mazewall.enforcer.api.MockNativeFileSystem().apply {
                onFstat = { _, buf ->
                    buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
                    LinuxNative.SyscallResult.Success(0L)
                }
            },
            process = dev.mazewall.enforcer.api.MockNativeProcess().apply {
            onPrctl = { command ->
                if (command is dev.mazewall.platform.syscall.PrctlCommand.SetSeccomp) {
                    LinuxNative.SyscallResult.Error(22, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        },
        )

        // Policy WITHOUT filesystem paths — Landlock will NOT be applied
        val policy = ProcessPolicyBuilder.denyList().block(Syscall.EXECVE).build()

        // PureJavaBpfEngine.install calls LinuxNative.raw.syscall(SECCOMP_SET_MODE_FILTER, ...)
        mockEngine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == dev.mazewall.platform.syscall.Arch
                .current()
                .seccompSyscallNumber
                .toLong()
            ) {
                LinuxNative.SyscallResult.Error(22, -1) // EINVAL
            } else {
                LinuxNative.SyscallResult.Success(42L)
            }
        }

        LinuxNative.setEngine(mockEngine)

        // Initial state
        val initialState = ContainerState()
        ContainmentStateRegistry.threadState = initialState

        assertFailsWith<dev.mazewall.platform.engine.NativeSyscallException> {
            ContainedExecutors.installOnCurrentThread(policy)
        }

        assertEquals(initialState.filterDepth, ContainmentStateRegistry.threadState.filterDepth)
        assertEquals(initialState.syscallActions, ContainmentStateRegistry.threadState.syscallActions)
        kotlin.test.assertIs<dev.mazewall.seccomp.SeccompInstallationState.Failed>(ContainmentStateRegistry.threadState.engineState)
        assertNull(ContainmentStateRegistry.threadState.landlockPolicy)
    }

    @Test
    fun `test state is NOT reverted on failure when Landlock IS applied`() {
        val mockPlatform = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun getLandlockAbiVersion(): Int = 5

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(5)

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
        }
        Platform.setProvider(mockPlatform)

        val mockEngine = MockNativeEngine(
            fileSystem = dev.mazewall.enforcer.api.MockNativeFileSystem().apply {
                onFstat = { _, buf ->
                    buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
                    LinuxNative.SyscallResult.Success(0L)
                }
            },
        )

        // Policy WITH filesystem paths — Landlock WILL be applied (and is irreversible)
        val policy = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()

        // PureJavaBpfEngine.install calls LinuxNative.raw.syscall(SECCOMP_SET_MODE_FILTER, ...)
        mockEngine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == dev.mazewall.platform.syscall.Arch
                .current()
                .seccompSyscallNumber
                .toLong()
            ) {
                LinuxNative.SyscallResult.Error(22, -1) // EINVAL
            } else {
                LinuxNative.SyscallResult.Success(42L)
            }
        }

        LinuxNative.setEngine(mockEngine)

        // Initial state
        val initialState = ContainerState()
        ContainmentStateRegistry.threadState = initialState

        assertFailsWith<dev.mazewall.enforcer.api.PartialInstallationException> {
            ContainedExecutors.installOnCurrentThread(policy)
        }

        // VERIFY: state was NOT reverted because Landlock was applied and is irreversible
        assertNotNull(ContainmentStateRegistry.threadState.landlockPolicy)
    }

    @Test
    fun `test WARN_AND_BYPASS failure path returns non-installed receipt with landlock in force`() {
        System.setProperty("dev.mazewall.fallback", "WARN_AND_BYPASS")
        val mockPlatform = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun getLandlockAbiVersion(): Int = 5

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(5)

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
        }
        Platform.setProvider(mockPlatform)

        val mockEngine = MockNativeEngine(
            fileSystem = dev.mazewall.enforcer.api.MockNativeFileSystem().apply {
                onFstat = { _, buf ->
                    buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
                    LinuxNative.SyscallResult.Success(0L)
                }
            },
        )

        // Policy WITH filesystem paths — Landlock WILL be applied before the seccomp failure
        val policy = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()

        mockEngine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == dev.mazewall.platform.syscall.Arch
                .current()
                .seccompSyscallNumber
                .toLong()
            ) {
                LinuxNative.SyscallResult.Error(22, -1) // EINVAL
            } else {
                LinuxNative.SyscallResult.Success(42L)
            }
        }

        LinuxNative.setEngine(mockEngine)

        val receipt = ContainedExecutors.installOnCurrentThread(policy)

        // VERIFY: no exception is thrown under WARN_AND_BYPASS; receipt reports uncontained,
        // but Landlock remains in force (irreversible).
        assertEquals(false, receipt.installed)
        assertEquals(true, receipt.landlockApplied)
    }
}
