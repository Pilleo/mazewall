package dev.mazewall.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockPlatformProvider
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.PrctlCommand
import java.time.Duration

/** Real owned workers with native installation mocked; never evidence of kernel enforcement. */
@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
fun <T> withMockManagedRuntime(block: (ManagedRuntime) -> T): T {
    val engine = MockNativeEngine().apply {
        process.onPrctl = { command -> LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L) }
    }
    LinuxNative.setEngine(engine)
    Platform.setProvider(MockPlatformProvider())
    return try {
        val timeout = Duration.ofSeconds(5)
        ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), timeout, timeout).use(block)
    } finally {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }
}
