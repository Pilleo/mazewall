package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.DrainReport
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ContainedExecutorTest {
    @Test
    fun `owned invocation retains its worker until physical retirement without a delegate view`() {
        val engine = MockNativeEngine().apply {
            process.onPrctl = { command -> LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L) }
        }
        LinuxNative.setEngine(engine)
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1L)

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

            override fun probeSeccompTsync(): Boolean = true

            override fun probeSeccompUserNotif(): Boolean = true

            override fun probeCetSupported(): Boolean = false
        })
        try {
            val timeout = Duration.ofSeconds(5)
            val caller = Thread.currentThread()
            ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), timeout, timeout).use { runtime ->
                val domain = runtime.prepare(WorkerPolicyBuilder.denyList().build(), DomainLimits(1, 1))
                val handle = runtime.submit(domain, Callable { Thread.currentThread() })
                val worker = handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
                assertTrue(worker !== caller)
                assertFalse(worker.isVirtual)
                assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(DrainReport.Complete, runtime.drain(timeout))
                assertFalse(worker.isAlive)
            }
        } finally {
            LinuxNative.resetToDefault()
            Platform.resetToDefault()
            ContainmentStateRegistry.threadState = ContainerState()
            ContainmentStateRegistry.processState = ContainerState()
        }
    }
}
