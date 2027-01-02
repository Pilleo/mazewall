@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.coroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

@NeedsFreshJvm
class TestProfilerCoroutinesKernelTest : BaseIntegrationTest() {
    @Test
    fun `coroutineContext attributes Dispatchers IO writes and orphans while allowing clean Default delay under forbidContendedFutex`() {
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            listOf("-Dkotlinx.coroutines.DefaultExecutor.keepAlive=$DEFAULT_EXECUTOR_KEEP_ALIVE_MS"),
            javaClass.name,
            "coroutinesKernelBody",
        )
    }

    fun coroutinesKernelBody() {
        val tempFile = Files.createTempFile("mazewall-coro-", ".tmp")
        try {
            // Pre-warm coroutine dispatchers and timer queue before kernel assertions to avoid one-time startup noise.
            runBlocking {
                withContext(Dispatchers.Default) { delay(1L) }
                withContext(Dispatchers.IO) { delay(1L) }
            }

            // 1. Mid-scope disk write on Dispatchers.IO is attributed to the assertIoBoundary scope.
            val diskSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("coro-disk-io")
                    .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val diskErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(diskSpec) {
                        runBlocking(KernelHound.coroutineContext()) {
                            withContext(Dispatchers.IO) {
                                Files.writeString(tempFile, "coro-mid-scope-write")
                            }
                        }
                    }
                }
            assertTrue(
                diskErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                "Expected FORBID_DISK_IO from Dispatchers.IO coroutine write in ${diskErr.message}",
            )

            // 2. Detached fire-and-forget launch(Dispatchers.IO) writing after scope return trips ORPHANED_ASYNC_IO.
            verifyOrphanedAsyncWrite(tempFile)

            // 3. Clean suspending delay() on Dispatchers.Default passes forbidContendedFutex without false positives on worker park.
            // Re-warm DefaultExecutor right before Step 3 in case prior steps exceeded its idle timeout under CI load.
            runBlocking {
                withContext(Dispatchers.Default) { delay(1L) }
            }
            val nonBlockingSpec =
                NonBlockingSpec
                    .builder()
                    .scopeName("coro-nonblocking-futex")
                    .ignoreClasspathJars(true)
                    .forbidContendedFutex(true)
                    .build()
            KernelHound.assertNonBlockingThreads(nonBlockingSpec) {
                runBlocking(KernelHound.coroutineContext()) {
                    withContext(Dispatchers.Default) {
                        repeat(3) {
                            delay(15L)
                        }
                    }
                }
            }

            // 4. Blocking file read on Dispatchers.Default inside coroutineContext still trips BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD.
            val blockingErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertNonBlockingThreads(nonBlockingSpec) {
                        runBlocking(KernelHound.coroutineContext()) {
                            withContext(Dispatchers.Default) {
                                val bytes = Files.readAllBytes(tempFile)
                                assertTrue(bytes.isNotEmpty())
                            }
                        }
                    }
                }
            assertTrue(
                blockingErr.violations.any { it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD },
                "Expected BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD on Dispatchers.Default in ${blockingErr.message}",
            )
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(tempFile)
        }
    }

    private companion object {
        const val DEFAULT_EXECUTOR_KEEP_ALIVE_MS = 60_000L
    }

    private fun verifyOrphanedAsyncWrite(tempFile: Path) {
        val orphanSpec =
            IoBoundarySpec
                .builder()
                .scopeName("coro-orphan-io")
                .forbidOrphanedAsyncIo(true)
                .orphanWindow(Duration.ofMillis(250L))
                .build()
        var detachedScope: CoroutineScope? = null
        var orphanJob: Job? = null
        val orphanErr =
            try {
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(orphanSpec) {
                        val scope = CoroutineScope(SupervisorJob() + KernelHound.coroutineContext())
                        detachedScope = scope
                        runBlocking(KernelHound.coroutineContext()) {
                            orphanJob =
                                scope.launch(Dispatchers.IO) {
                                    delay(40L)
                                    Files.writeString(tempFile, "orphaned-coro-write")
                                }
                        }
                    }
                }
            } finally {
                orphanJob?.let { job -> runBlocking { job.join() } }
                detachedScope?.cancel()
            }
        assertTrue(
            orphanErr.violations.any { it.rule == ViolationRule.ORPHANED_ASYNC_IO },
            "Expected ORPHANED_ASYNC_IO from detached launch(Dispatchers.IO) in ${orphanErr.message}",
        )
    }
}
