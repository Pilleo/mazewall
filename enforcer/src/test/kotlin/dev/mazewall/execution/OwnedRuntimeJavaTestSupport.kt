package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.PrctlCommand
import java.time.Duration

/** Java consumer fixture owns only reversible native/provider test seams. */
internal object OwnedRuntimeJavaTestSupport {
    @JvmStatic
    fun open(): ManagedRuntime {
        LinuxNative.setEngine(
            MockNativeEngine().apply {
            process.onPrctl = { command -> LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L) }
        },
        )
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1L)

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

            override fun probeSeccompTsync(): Boolean = true

            override fun probeSeccompUserNotif(): Boolean = true

            override fun probeCetSupported(): Boolean = false
        })
        return ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), Duration.ofSeconds(5), Duration.ofSeconds(5))
    }

    @JvmStatic
    fun reset() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }
}
