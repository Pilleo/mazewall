package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.compile
import dev.mazewall.enforcer.api.execution.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assumptions.assumeFalse
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

@NeedsFreshJvm
class ContainedExecutorsTest : BaseIntegrationTest() {
    fun testOwnedBlocksExecve() {
        val timeout = Duration.ofSeconds(10)
        val baseline = ProcessPolicyBuilder.denyList().allowNonThreadClone().build()
        ManagedRuntime.open(baseline, timeout, timeout).use { runtime ->
            val domain = runtime.prepare(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), DomainLimits(1, 1))
            val future = runtime.submit(domain, java.util.concurrent.Callable { ProcessBuilder("echo", "hello").start() })
            val failure = assertFailsWith<ExecutionException> { future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) }
            assertIs<ContainmentViolationException>(failure.cause)
            assertIs<ExecutionEnd.Finished>(future.executionEnd().toCompletableFuture().get(10, TimeUnit.SECONDS))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
        }
    }

    fun testPerThreadIsolation() {
        val timeout = Duration.ofSeconds(10)
        val baseline = ProcessPolicyBuilder.denyList().allowNonThreadClone().build()
        ManagedRuntime.open(baseline, timeout, timeout).use { runtime ->
            val domain = runtime.prepare(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), DomainLimits(1, 1))
            val future = runtime.submit(domain, java.util.concurrent.Callable { "installed" })
            assertEquals("installed", future.result().toCompletableFuture().get(10, TimeUnit.SECONDS))
            assertIs<ExecutionEnd.Finished>(future.executionEnd().toCompletableFuture().get(10, TimeUnit.SECONDS))
            // The explicit launch-compatible process floor retains this caller control.
            val process = ProcessBuilder("echo", "uncontained").start()
            try {
                assertTrue(process.waitFor(10, TimeUnit.SECONDS))
                assertEquals(0, process.exitValue())
            } finally {
                if (process.isAlive) {
                    process.destroyForcibly()
                    assertTrue(process.waitFor(10, TimeUnit.SECONDS))
                }
            }
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
        }
    }

    fun testOwnedContainsAllTasks() {
        val timeout = Duration.ofSeconds(10)
        val baseline = ProcessPolicyBuilder.denyList().allowNonThreadClone().build()
        ManagedRuntime.open(baseline, timeout, timeout).use { runtime ->
            val domain = runtime.prepare(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), DomainLimits(2, 2))
            val tasks = listOf(
                java.util.concurrent.Callable { ProcessBuilder("echo", "1").start() },
                java.util.concurrent.Callable { ProcessBuilder("echo", "2").start() },
            )
            val futures = tasks.map { runtime.submit(domain, it) }
            for (future in futures) {
                val failure = assertFailsWith<ExecutionException> { future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) }
                assertIs<ContainmentViolationException>(failure.cause)
                assertIs<ExecutionEnd.Finished>(future.executionEnd().toCompletableFuture().get(10, TimeUnit.SECONDS))
            }
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
        }
    }

    fun testOwnedContainsSingleResult() {
        val timeout = Duration.ofSeconds(10)
        val baseline = ProcessPolicyBuilder.denyList().allowNonThreadClone().build()
        ManagedRuntime.open(baseline, timeout, timeout).use { runtime ->
            val domain = runtime.prepare(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), DomainLimits(2, 2))
            val future = runtime.submit(
                domain,
                java.util.concurrent.Callable {
                    Runtime.getRuntime().exec(arrayOf("echo", "fail"))
                    "should not reach here"
                },
            )
            val failure = assertFailsWith<ExecutionException> { future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) }
            assertIs<ContainmentViolationException>(failure.cause)
            assertIs<ExecutionEnd.Finished>(future.executionEnd().toCompletableFuture().get(10, TimeUnit.SECONDS))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
        }
    }

    fun testHierarchicalLandlockStackingSuccess() {
        val parent = java.nio.file.Files
            .createTempDirectory("landlock-stack")
        val child = java.nio.file.Files
            .createDirectory(parent.resolve("child"))
        val executor = Executors.newSingleThreadExecutor()
        try {
            val future = executor.submit(
                java.util.concurrent.Callable {
                ContainedExecutors.installOnCurrentThread(
                    WorkerPolicyBuilder
                        .denyList()
                        .allowFsRead(parent.toString())
                        .build(),
                )
                ContainedExecutors.installOnCurrentThread(
                    WorkerPolicyBuilder
                        .denyList()
                        .allowFsRead(child.toString())
                        .build(),
                )
                "success"
            },
            )
            if (future.get() != "success") throw IllegalStateException("Failed")
        } finally {
            executor.shutdown()
            parent.toFile().deleteRecursively()
        }
    }

    fun testHierarchicalLandlockStackingFailureOnExpansion() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            val future = executor.submit {
                ContainedExecutors.installOnCurrentThread(WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build())
                ContainedExecutors.installOnCurrentThread(WorkerPolicyBuilder.denyList().allowFsRead("/etc").build())
            }
            try {
                future.get()
                throw IllegalStateException("Should have failed")
            } catch (e: ExecutionException) {
                val cause = e.cause
                if (cause !is IllegalStateException || cause.message?.contains("Cannot expand Landlock") != true) {
                    throw e
                }
            }
        } finally {
            executor.shutdown()
        }
    }

    fun testHierarchicalLandlockStackingFailureOnComponentBoundaryMismatch() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            val future = executor.submit {
                ContainedExecutors.installOnCurrentThread(
                    WorkerPolicyBuilder
                        .denyList()
                        .allowFsRead(
                        dev.mazewall.platform.lifecycle.SandboxedPath
                    .of("/tmp", true),
                    ).build(),
                )
                ContainedExecutors.installOnCurrentThread(
                    WorkerPolicyBuilder
                        .denyList()
                        .allowFsRead(
                        dev.mazewall.platform.lifecycle.SandboxedPath
                    .of("/tmp-foo", true),
                    ).build(),
                )
            }
            try {
                future.get()
                throw IllegalStateException("Should have failed")
            } catch (e: ExecutionException) {
                val cause = e.cause
                if (cause !is IllegalStateException || cause.message?.contains("Cannot expand Landlock") != true) {
                    throw e
                }
            }
        } finally {
            executor.shutdown()
        }
    }

    fun testHierarchicalLandlockStackingIdenticalPaths() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            val future = executor.submit(
                java.util.concurrent.Callable {
                val p = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()
                ContainedExecutors.installOnCurrentThread(p)
                ContainedExecutors.installOnCurrentThread(p)
                "success"
            },
            )
            if (future.get() != "success") throw IllegalStateException("Failed")
        } finally {
            executor.shutdown()
        }
    }

    @Test
    fun `test owned worker blocks execve`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testOwnedBlocksExecve")
    }

    @Test
    fun `test graceful degradation fallback`() {
        val osName = System.getProperty("os.name")
        assumeFalse(osName.equals("Linux", ignoreCase = true), "Test is for non-Linux platforms only")

        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit(
            java.util.concurrent.Callable {
            ContainedExecutors.installOnCurrentThread(ProcessPolicyBuilder.denyList().blockProcessCreation().build()).use { receipt ->
                receipt.requireInstalled()
                "success"
            }
        },
        )

        val ex = assertFailsWith<ExecutionException> {
            future.get(10, TimeUnit.SECONDS)
        }
        assertTrue(ex.cause is UnsupportedOperationException)
        assertTrue(ex.cause?.message?.contains("does not support") == true)

        executor.shutdown()
        assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
    }

    @Test
    fun `test per-thread isolation (TSYNC bug fix)`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testPerThreadIsolation")
    }

    @Test
    fun `owned submissions apply containment to all tasks`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testOwnedContainsAllTasks")
    }

    @Test
    fun `owned single result applies containment`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testOwnedContainsSingleResult")
    }

    @Test
    fun `owned multiple and single results respect finite waits`() {
        assumeLandlockAbiAtLeast(5)
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "testOwnedResultTimeouts")
    }

    fun testOwnedResultTimeouts() {
        val timeout = Duration.ofSeconds(5)
        ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), timeout, timeout).use { runtime ->
            val domain = runtime.prepare(
                WorkerPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .allowJvmClasspath()
                .build(),
                DomainLimits(2, 2),
            )
            val tasks = listOf(
                java.util.concurrent.Callable { "task1" },
                java.util.concurrent.Callable { "task2" },
            )
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            val results = tasks.map { runtime.submit(domain, it) }
            assertEquals(2, results.size)
            assertEquals<String>("task1", results[0].result().toCompletableFuture().get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS))
            assertEquals<String>("task2", results[1].result().toCompletableFuture().get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS))
            results.forEach { assertIs<ExecutionEnd.Finished>(it.executionEnd().toCompletableFuture().get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)) }

            val nextDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            val next = tasks.map { runtime.submit(domain, it) }
            val any = java.util.concurrent.CompletableFuture
                .anyOf(*next.map { it.result().toCompletableFuture() }.toTypedArray())
                .get(nextDeadline - System.nanoTime(), TimeUnit.NANOSECONDS)
            assertTrue(any == "task1" || any == "task2")
            next.forEach { assertIs<ExecutionEnd.Finished>(it.executionEnd().toCompletableFuture().get(nextDeadline - System.nanoTime(), TimeUnit.NANOSECONDS)) }
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
        }
    }

    @Test
    fun `test hierarchical Landlock stacking success`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testHierarchicalLandlockStackingSuccess")
    }

    @Test
    fun `test hierarchical Landlock stacking failure on expansion`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testHierarchicalLandlockStackingFailureOnExpansion")
    }

    @Test
    fun `test hierarchical Landlock stacking failure on component boundary mismatch`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testHierarchicalLandlockStackingFailureOnComponentBoundaryMismatch")
    }

    @Test
    fun `test hierarchical Landlock stacking identical paths`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testHierarchicalLandlockStackingIdenticalPaths")
    }
}
