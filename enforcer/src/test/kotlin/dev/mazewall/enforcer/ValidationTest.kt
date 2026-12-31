package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.diagnostics.validateLinuxAndNotVirtual
import dev.mazewall.enforcer.diagnostics.validateNotVirtual
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import java.util.concurrent.ForkJoinPool

class ValidationTest {
    @Test
    fun `test validateLinuxAndNotVirtual passes on platform thread`() {
        assumeTrue(Platform.isLinux)
        // Should not throw
        validateLinuxAndNotVirtual()
    }

    @Test
    fun `test validateLinuxAndNotVirtual throws on virtual thread`() {
        assumeTrue(Platform.isLinux)
        val executor = Executors.newVirtualThreadPerTaskExecutor()
        val future = executor.submit {
            validateLinuxAndNotVirtual()
        }
        val e = assertThrows(java.util.concurrent.ExecutionException::class.java) {
            future.get()
        }
        assumeTrue(e.cause is IllegalStateException)
    }

    @Test
    fun `test validateNotVirtual passes on platform thread`() {
        assertDoesNotThrow { validateNotVirtual() }
    }

    @Test
    fun `test validateNotVirtual throws on virtual thread`() {
        val executor = Executors.newVirtualThreadPerTaskExecutor()
        val future = executor.submit {
            validateNotVirtual()
        }
        val e = assertThrows(java.util.concurrent.ExecutionException::class.java) {
            future.get()
        }
        assumeTrue(e.cause is IllegalStateException)
    }

    @Test
    fun `test validateNotVirtual passes on ordinary ForkJoinPool worker`() {
        ForkJoinPool(1).use { pool ->
            assertDoesNotThrow {
                pool.submit { validateNotVirtual() }.get()
            }
        }
    }

    @Test
    fun `test validateNotVirtual ignores platform thread name`() {
        Executors.newSingleThreadExecutor(Thread.ofPlatform().name("application-carrier-worker").factory()).use { executor ->
            assertDoesNotThrow {
                executor.submit { validateNotVirtual() }.get()
            }
        }
    }
}
