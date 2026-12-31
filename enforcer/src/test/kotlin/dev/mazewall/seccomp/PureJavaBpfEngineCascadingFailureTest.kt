package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.compile
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PureJavaBpfEngineCascadingFailureTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        dev.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @Test
    fun `test cascading failure when prctl is blocked by existing filter`() {
        val mockProcess = object : dev.mazewall.enforcer.api.MockNativeProcess() {
            override fun prctl(command: dev.mazewall.platform.syscall.PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                lastPrctlCommand = command
                return if (command is dev.mazewall.platform.syscall.PrctlCommand.GetSeccomp) {
                    LinuxNative.SyscallResult.Error(1, -1L) // EPERM
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess)
        LinuxNative.setEngine(mockEngine)

        // 1. Simulate an existing state where prctl is blocked.
        // This simulates a previous filter that was already installed in the kernel.
        ContainmentStateRegistry.threadState = ContainerState(
            syscallActions = mapOf(Syscall.PRCTL to SeccompAction.ACT_ERRNO()),
        )

        // 2. Try to install a new policy that ALLOWS prctl.
        val policy = ProcessPolicyBuilder
            .denyList()
            .allow(Syscall.PRCTL)
            .build()
        val compiled = policy.definition.compile(Arch.current())

        // The installation should succeed because the engine realizes prctl is already blocked
        // by a previous filter and skips the verification call that would otherwise fail.
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            PureJavaBpfEngine.install(compiled)
        }
    }
}
