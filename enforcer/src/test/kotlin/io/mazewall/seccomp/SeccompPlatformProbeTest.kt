package io.mazewall.seccomp

import io.mazewall.enforcer.api.CapturedPlatform
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.enforcer.api.MockNativeProcess
import io.mazewall.enforcer.api.MockPlatformProvider
import io.mazewall.enforcer.api.PolicyCompilationCache
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.compile
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.landlock.Landlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SeccompPlatformProbeTest {
    @Test
    fun `seccomp platform probe evaluates osName and osArch seams without system properties`() {
        val healthyEngine =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    when (cmd) {
                        PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(0L)
                        is PrctlCommand.SetSeccomp -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                        else -> LinuxNative.SyscallResult.Success(0L)
                    }
                }
                onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EFAULT, -1L) }
            }

        assertTrue(SeccompPlatformProbe.isLinux("Linux"))
        assertFalse(SeccompPlatformProbe.isLinux("macOS"))
        assertThrows<UnsupportedOperationException> { SeccompPlatformProbe.validateLinux("macOS") }

        assertTrue(SeccompPlatformProbe.isArchitectureSupported("amd64"))
        assertTrue(SeccompPlatformProbe.isArchitectureSupported("aarch64"))
        assertFalse(SeccompPlatformProbe.isArchitectureSupported("mips"))

        assertTrue(SeccompPlatformProbe.isSupported(healthyEngine, osName = "Linux", osArch = "amd64"))
        assertFalse(SeccompPlatformProbe.isSupported(healthyEngine, osName = "macOS", osArch = "amd64"))
        assertFalse(SeccompPlatformProbe.isSupported(healthyEngine, osName = "Linux", osArch = "mips"))

        assertTrue(SeccompPlatformProbe.isSeccompTsyncSupported(healthyEngine, osName = "Linux", osArch = "aarch64"))
        assertFalse(SeccompPlatformProbe.isSeccompTsyncSupported(healthyEngine, osName = "macOS", osArch = "aarch64"))
        assertFalse(SeccompPlatformProbe.isSeccompTsyncSupported(healthyEngine, osName = "Linux", osArch = "mips"))
    }

    @Test
    fun `captured platform CET eligibility and Landlock osName check respect parameters`() {
        val linuxAmd64 = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockOsArch = "amd64"
        }
        val linuxArm64 = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockOsArch = "aarch64"
        }
        val macAmd64 = MockPlatformProvider().apply {
            mockOsName = "macOS"
            mockOsArch = "amd64"
        }
        val linuxMips = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockOsArch = "mips"
        }

        assertTrue(CapturedPlatform(linuxAmd64).isCetEligible)
        assertFalse(CapturedPlatform(linuxArm64).isCetEligible)
        assertFalse(CapturedPlatform(macAmd64).isCetEligible)
        assertFalse(CapturedPlatform(linuxMips).isCetEligible)

        assertFalse(Landlock.isSupported("macOS"))
    }

    @Test
    fun `PureJavaBpfEngine installWithPublication uses explicit arch without mutating os arch`() {
        val previousState = ContainmentStateRegistry.threadState
        val observedSyscalls = mutableListOf<Long>()
        var appliedCallback = false
        val mockProcess =
            MockNativeProcess().apply {
                onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetSeccomp) {
                        LinuxNative.SyscallResult.Success(2L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
            }
        val mockEngine =
            MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
                onSyscall = { nr, _, _, _, _, _, _ ->
                    observedSyscalls += nr
                    LinuxNative.SyscallResult.Success(0L)
                }
            }

        try {
            val compiled = ProcessPolicyBuilder
                .denyList(RuntimeProfile.NATIVE_IMAGE)
                .build()
                .definition
                .compile(Arch.AARCH64)
            PureJavaBpfEngine.installWithPublication(
                policy = compiled,
                processWide = false,
                native = mockEngine,
                isLinux = true,
                arch = Arch.AARCH64,
            ) {
                appliedCallback = true
            }
            assertTrue(appliedCallback)
            assertEquals(listOf(Arch.AARCH64.seccompSyscallNumber.toLong()), observedSyscalls)
        } finally {
            ContainmentStateRegistry.threadState = previousState
            PolicyCompilationCache.clear()
        }
    }
}
