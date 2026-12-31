package dev.mazewall.testing

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyCompilationCache
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.LinuxNative

/** Resets reversible process-wide test seams and guards against leaked process state after every JUnit test. */
internal object GlobalTestState {
    private const val DEFAULT_YAMA_PATH = "/proc/sys/kernel/yama/ptrace_scope"

    fun resetAll() {
        PolicyCompilationCache.clear()
        MazewallEvents.clear()
        MazewallEvents.failOnListenerError = false
        Platform.resetToDefault()
        LinuxNative.resetToDefault()
        RealPlatformProvider.yamaPath = DEFAULT_YAMA_PATH
        ContainmentStateRegistry.threadState = ContainerState()
        val leakedProcessState = ContainmentStateRegistry.processState
        check(leakedProcessState == ContainerState()) {
            "Test leaked ContainmentStateRegistry.processState: $leakedProcessState"
        }
    }
}
