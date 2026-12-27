package io.mazewall.enforcer

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyState
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

class InstallationReceiptMatrixTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
        System.clearProperty("io.mazewall.fallback")
    }

    data class MatrixScenario(
        val name: String,
        val policy: Policy<*, PolicyState.Uncompiled>,
        val seccompError: Int? = null,
        val fallback: String? = null,
        val expectedInstalled: Boolean? = null,
        val expectedLandlockApplied: Boolean? = null,
        val expectThrows: Boolean = false,
    ) {
        override fun toString(): String = name
    }

    companion object {
        @JvmStatic
        fun matrixScenarios(): Stream<MatrixScenario> {
            val seccompOnlyPolicy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).block(Syscall.EXECVE).build()
            val landlockPolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).allowFsRead("/tmp").build()
            val emptyPolicy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()

            return Stream.of(
                MatrixScenario(
                    name = "case A - seccomp only policy with seccomp mock success",
                    policy = seccompOnlyPolicy,
                    expectedInstalled = true,
                    expectedLandlockApplied = false,
                ),
                MatrixScenario(
                    name = "case B - Landlock and seccomp policy both mock success",
                    policy = landlockPolicy,
                    expectedInstalled = true,
                ),
                MatrixScenario(
                    name = "case D - Landlock apply succeeds seccomp fails with FAIL fallback",
                    policy = landlockPolicy,
                    seccompError = 22,
                    fallback = "FAIL",
                    expectThrows = true,
                ),
                MatrixScenario(
                    name = "case E - Landlock apply succeeds seccomp fails with WARN_AND_BYPASS",
                    policy = landlockPolicy,
                    seccompError = 22,
                    fallback = "WARN_AND_BYPASS",
                    expectedInstalled = false,
                ),
                MatrixScenario(
                    name = "case F - no Landlock seccomp fails with WARN_AND_BYPASS",
                    policy = seccompOnlyPolicy,
                    seccompError = 22,
                    fallback = "WARN_AND_BYPASS",
                    expectedInstalled = false,
                    expectedLandlockApplied = false,
                ),
                MatrixScenario(
                    name = "case G - policy with no Landlock and no extra blocks",
                    policy = emptyPolicy,
                    expectedLandlockApplied = false,
                ),
            )
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("matrixScenarios")
    fun `verify installation receipt decision matrix`(scenario: MatrixScenario) {
        if (scenario.fallback != null) {
            System.setProperty("io.mazewall.fallback", scenario.fallback)
        }

        val mockPlatform = object : io.mazewall.enforcer.api.PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun getLandlockAbiVersion(): Int = 5

            override fun getLandlockCapability(): io.mazewall.enforcer.api.KernelCapability<Int> =
                io.mazewall.enforcer.api.KernelCapability
                .Available(5)

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1L)
        }
        Platform.setProvider(mockPlatform)

        val mockEngine = MockNativeEngine()
        mockEngine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(io.mazewall.ffi.Layouts.STAT_MODE_OFFSET, io.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        mockEngine.process.onPrctl = { command ->
            if (scenario.seccompError != null) {
                if (command is io.mazewall.platform.syscall.PrctlCommand.SetSeccomp) {
                    LinuxNative.SyscallResult.Error(scenario.seccompError, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            } else {
                if (command is io.mazewall.platform.syscall.PrctlCommand.GetSeccomp) {
                    LinuxNative.SyscallResult.Success(2L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        mockEngine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (scenario.seccompError != null &&
                nr == io.mazewall.platform.syscall.Arch
                .current()
                .seccompSyscallNumber
                .toLong()
            ) {
                LinuxNative.SyscallResult.Error(scenario.seccompError, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        LinuxNative.setEngine(mockEngine)

        if (scenario.expectThrows) {
            assertThrows<Exception> {
                ContainedExecutors.installOnCurrentThread(scenario.policy)
            }
        } else {
            val receipt = ContainedExecutors.installOnCurrentThread(scenario.policy)
            if (scenario.expectedInstalled != null) {
                assertEquals(scenario.expectedInstalled, receipt.installed, "receipt.installed mismatch")
            }
            if (scenario.expectedLandlockApplied != null) {
                assertEquals(scenario.expectedLandlockApplied, receipt.landlockApplied, "receipt.landlockApplied mismatch")
            }
        }
    }
}
