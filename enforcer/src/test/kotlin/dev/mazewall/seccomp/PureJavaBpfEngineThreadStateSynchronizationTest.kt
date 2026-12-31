package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeProcess
import dev.mazewall.enforcer.api.MockPlatformProvider
import dev.mazewall.enforcer.api.Platform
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
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import kotlin.test.assertEquals

class PureJavaBpfEngineThreadStateSynchronizationTest {
    @BeforeEach
    fun setUp() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.resetToDefault()
        dev.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
    }

    @AfterEach
    fun tearDown() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
        Platform.resetToDefault()
        LinuxNative.resetToDefault()
        dev.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
    }

    @Test
    fun `test installOnProcess synchronizes engineState to sibling threads`() {
        // Setup mock engine
        val mockProcess = MockNativeProcess()
        mockProcess.onPrctl = { command ->
            when {
                command is PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                command is PrctlCommand.SetSeccomp && command.mode == -1L ->
                    LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EINVAL, -1L)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess)
        mockEngine.onSyscall = { _, _, _, arg3, _, _, _ ->
            if (arg3 is NativeArg.NullArg) {
                LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EFAULT, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        LinuxNative.setEngine(mockEngine)

        val policy = ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
            .definition
            .compile(Arch.current())

        // Ensure initially uninitialized/unprivileged
        assertEquals(EngineState.UnprivilegedImpl, PureJavaBpfEngine.state)

        // Run installOnProcess on main thread
        PureJavaBpfEngine.installOnProcess(policy)

        // Main thread should be LoadedImpl (Verified)
        assertEquals(EngineState.LoadedImpl, PureJavaBpfEngine.state)

        // Sibling thread should also see LoadedImpl (Verified)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val siblingState = executor
                .submit<EngineState> {
                PureJavaBpfEngine.state
            }.get()
            assertEquals(EngineState.LoadedImpl, siblingState, "Sibling thread must see the process-wide seccomp state as Loaded")
        } finally {
            executor.shutdown()
        }
    }
}
