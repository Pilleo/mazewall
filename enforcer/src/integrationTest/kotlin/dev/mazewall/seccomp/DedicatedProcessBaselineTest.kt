package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class DedicatedProcessBaselineTest {
    @Test
    fun `dedicated baseline restricts already running sibling and allows JDK read`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "verifyExistingSibling")
    }

    fun verifyExistingSibling() {
        val forbidden = Path.of("/etc/passwd")
        check(Files.readAllBytes(forbidden).isNotEmpty()) // Positive control before restriction.
        withExistingSibling(siblingBody = { proceed ->
            val read = runCatching {
                check(proceed.await(10, TimeUnit.SECONDS))
                Files.readAllBytes(forbidden)
            }
            val failure = read.exceptionOrNull()
            // Only typed filesystem denial proves the existing thread acquired Landlock.
            when {
                failure == null -> AssertionError("existing sibling escaped process Landlock")
                (failure as? AccessDeniedException) != null -> null
                else -> failure
            }?.let { throw it }
        }) {
            val receipt = ContainedExecutors.installOnDedicatedProcess(
                WorkerPolicyBuilder.denyList().allowJvmClasspath().build(),
                ProcessPolicyBuilder.denyList().blockProcessCreation().build(),
                ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build(),
            )
            check(receipt.processWide && receipt.installed && receipt.landlockApplied)
            check(Files.readAllBytes(Path.of(System.getProperty("java.home"), "release")).isNotEmpty())
        }
    }

    private fun withExistingSibling(
        siblingBody: (CountDownLatch) -> Unit,
        ownerBody: () -> Unit,
    ) {
        val ready = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val outcome = AtomicReference<Throwable?>()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        var failure: Throwable? = null
        var interrupted = false
        val sibling = Thread.ofPlatform().start {
            outcome.set(
                runCatching {
                    ready.countDown()
                    siblingBody(proceed)
                }.exceptionOrNull(),
            )
        }
        try {
            runCatching {
                check(ready.await(remaining(deadline), TimeUnit.NANOSECONDS))
                ownerBody()
            }.exceptionOrNull()?.let { caught ->
                if (caught is InterruptedException) interrupted = true
                failure = CleanupFailures.merge(failure, caught)
            }
        } finally {
            proceed.countDown()
            while (sibling.isAlive && System.nanoTime() < deadline) {
                try {
                    TimeUnit.NANOSECONDS.timedJoin(sibling, remaining(deadline))
                } catch (caught: InterruptedException) {
                    interrupted = true
                    failure = CleanupFailures.merge(failure, caught)
                }
            }
            if (sibling.isAlive) {
                failure = CleanupFailures.merge(failure, IllegalStateException("owned sibling retirement exceeded original 10s budget"))
            } else {
                outcome.get()?.let { failure = CleanupFailures.merge(failure, it) }
            }
            if (Thread.interrupted()) {
                interrupted = true
            }
            if (interrupted) Thread.currentThread().interrupt()
        }
        failure?.let { throw it }
    }

    private fun remaining(deadline: Long): Long = (deadline - System.nanoTime()).coerceAtLeast(1)
}
