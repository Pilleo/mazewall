package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockPlatformProvider
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyCompilationCache
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class HighConcurrencyInstallationTest {
    @BeforeEach
    fun setup() {
        val mockProcess = object : dev.mazewall.enforcer.api.MockNativeProcess() {
            override fun prctl(command: dev.mazewall.platform.syscall.PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                // PR_GET_SECCOMP is option 21
                if (command is dev.mazewall.platform.syscall.PrctlCommand.GetSeccomp) {
                    return LinuxNative.SyscallResult.Success(2L)
                }
                return LinuxNative.SyscallResult.Success(0L)
            }
        }
        LinuxNative.setEngine(MockNativeEngine(process = mockProcess))
        Platform.setProvider(MockPlatformProvider())
        dev.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
    }

    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        dev.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
    }

    @Test
    fun `high concurrency installation of identical policies`() {
        val executor = Executors.newFixedThreadPool(16)
        val policy = ProcessPolicyBuilder.denyList().build()
        val taskCount = 2000
        val completedCount = AtomicInteger(0)

        // Warm up
        repeat(100) {
            executor.execute {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    completedCount.incrementAndGet()
                }
            }
        }

        val startTime = System.nanoTime()
        repeat(taskCount) {
            executor.execute {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    completedCount.incrementAndGet()
                }
            }
        }

        executor.shutdown()
        assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS), "Executor did not terminate in time")
        val duration = System.nanoTime() - startTime

        assertEquals(taskCount + 100, completedCount.get(), "Not all tasks completed")
        val millis = TimeUnit.NANOSECONDS.toMillis(duration)
        assertTrue(millis < 2000, "Performance improvement not observed: $millis ms")
    }

    @Test
    fun `high concurrency installation with exceptions`() {
        val executor = Executors.newFixedThreadPool(16)
        val policy = ProcessPolicyBuilder.denyList().build()
        val taskCount = 1000
        val enteredCount = AtomicInteger()
        val endedCount = AtomicInteger()

        repeat(taskCount) {
            executor.execute {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                enteredCount.incrementAndGet()
                try {
                throw IllegalStateException("Simulated task failure")
                } finally {
                    endedCount.incrementAndGet()
                }
                }
            }
        }

        executor.shutdown()
        assertTrue(executor.awaitTermination(60, TimeUnit.SECONDS), "Executor did not terminate in time")
        assertEquals(taskCount, enteredCount.get())
        assertEquals(taskCount, endedCount.get())
    }
}
