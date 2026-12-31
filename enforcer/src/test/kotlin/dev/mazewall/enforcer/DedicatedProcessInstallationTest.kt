package dev.mazewall.enforcer

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class DedicatedProcessInstallationTest {
    @Test
    fun `dedicated worker rejects installation from virtual thread`() {
        val outcome = java.util.concurrent.CompletableFuture<Throwable>()
        val thread = Thread.ofVirtual().start {
            try {
                ContainedExecutors.installOnDedicatedProcess(
                    ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build(),
                )
                outcome.complete(AssertionError("virtual-thread installation unexpectedly succeeded"))
            } catch (failure: Throwable) {
                outcome.complete(failure)
            }
        }
        val failure = outcome.get(5, java.util.concurrent.TimeUnit.SECONDS)
        thread.join(5_000)
        assertFalse(thread.isAlive)
        assertInstanceOf(IllegalStateException::class.java, failure)
        assertTrue(failure.message.orEmpty().contains("virtual", ignoreCase = true))
    }

    @AfterEach
    fun reset() {
        Platform.resetToDefault()
        System.clearProperty("dev.mazewall.fallback")
    }

    @Test
    fun `dedicated worker cannot accept thread-only Landlock without TSYNC`() {
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getLandlockAbiVersion(): Int = 7

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(7)
        })
        val failure = assertThrows(IllegalStateException::class.java) {
            ContainedExecutors.installOnDedicatedProcess(WorkerPolicyBuilder.denyList().allowJvmClasspath().build())
        }
        assertTrue(failure.message.orEmpty().contains("TSYNC"))
        val scopedFailure = assertThrows(IllegalStateException::class.java) {
            installOnSignalIsolatedDedicatedProcess(WorkerPolicyBuilder.denyList().allowJvmClasspath().build())
        }
        assertTrue(scopedFailure.message.orEmpty().contains("TSYNC"))
    }

    @Test
    fun `dedicated worker rejects fallback before installing anything`() {
        System.setProperty("dev.mazewall.fallback", "SILENT_BYPASS")
        val failure = assertThrows(IllegalStateException::class.java) {
            ContainedExecutors.installOnDedicatedProcess(
                ProcessPolicyBuilder
                .denyList()
                .allowNonThreadClone()
                .blockNetwork()
                .build(),
            )
        }
        assertTrue(failure.message.orEmpty().contains("fallback"))
        val scopedFailure = assertThrows(IllegalStateException::class.java) {
            installOnSignalIsolatedDedicatedProcess(WorkerPolicyBuilder.denyList().allowJvmClasspath().build())
        }
        assertTrue(scopedFailure.message.orEmpty().contains("fallback"))
    }
}
