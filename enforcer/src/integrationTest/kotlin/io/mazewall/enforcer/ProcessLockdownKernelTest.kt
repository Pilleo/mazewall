package io.mazewall.enforcer

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.platform.native.LinuxNative
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class ProcessLockdownKernelTest : BaseIntegrationTest() {
    @Test
    fun `all ProcessLockdown presets synchronize across pre-existing and newly spawned threads`() {
        for (preset in ProcessLockdown.Preset.entries) {
            IsolatedProcessTester.runIsolatedTest(SubprocessMain::class.java.name, preset.name)
        }
    }

    @Test
    fun `selfVerify active check succeeds under ProcessLockdown`() {
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            SubprocessMain::class.java.name,
            listOf("-Dio.mazewall.selfVerify=true"),
            ProcessLockdown.Preset.MAZEWALL.name,
        )
    }

    @Test
    fun `virtual thread refuses ProcessLockdown install without mutating process seccomp state`() {
        IsolatedProcessTester.runIsolatedTest(VirtualThreadRefusalMain::class.java.name)
    }

    object SubprocessMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val preset = ProcessLockdown.Preset.valueOf(args.single())
            val preReady = CountDownLatch(1)
            val installed = CountDownLatch(1)
            val preTid = AtomicInteger(-1)
            val workerFailure = AtomicReference<Throwable?>()

            val preExisting = Thread.ofPlatform().name("pre-lockdown-worker").start {
                try {
                    val tid = LinuxNative.process.gettid().value
                    preTid.set(tid)
                    assertEquals(0, readSeccompMode(tid), "Pre-existing thread must start unfiltered")
                    preReady.countDown()
                    check(installed.await(WAIT_SECONDS, TimeUnit.SECONDS)) { "Timed out waiting for install" }
                    assertEquals(2, readSeccompMode(tid), "TSYNC must transition pre-existing thread to seccomp filter mode")
                    assertExecDenied("pre-existing platform thread")
                } catch (failure: Throwable) {
                    workerFailure.compareAndSet(null, failure)
                }
            }

            assertTrue(preReady.await(WAIT_SECONDS, TimeUnit.SECONDS))
            val first = ProcessLockdown.install(preset, RuntimeProfile.HOTSPOT_JIT)
            assertTrue(first.filterDepth >= 1, "Installed filter depth must be positive for $preset")
            installed.countDown()

            preExisting.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
            assertTrue(!preExisting.isAlive, "Pre-existing thread must finish cleanly")
            workerFailure.get()?.let { throw it }

            val repeated = ProcessLockdown.install(preset, RuntimeProfile.HOTSPOT_JIT)
            assertEquals(first.filterDepth, repeated.filterDepth, "Repeated install for $preset must be idempotent")

            assertExecDenied("calling platform thread")
            runCheckedOnThread("post-lockdown-platform", Thread.ofPlatform()) {
                assertExecDenied("new platform thread")
            }
            runCheckedOnThread("post-lockdown-vthread", Thread.ofVirtual()) {
                assertExecDenied("new virtual thread")
            }

            val poolSum = ForkJoinPool.commonPool().submit<Int> { 40 + 2 }.get(WAIT_SECONDS, TimeUnit.SECONDS)
            assertEquals(42, poolSum)

            var accumulator = 0L
            for (i in 1..JIT_WARMUP_ITERATIONS) {
                accumulator += mixHash(i.toLong())
            }
            assertTrue(accumulator != 0L, "Post-lockdown HotSpot JIT execution must remain operational")
        }

        private fun runCheckedOnThread(
            name: String,
            builder: Thread.Builder,
            block: () -> Unit,
        ) {
            val failure = AtomicReference<Throwable?>()
            val thread = builder.name(name).start {
                try {
                    block()
                } catch (caught: Throwable) {
                    failure.set(caught)
                }
            }
            thread.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
            assertTrue(!thread.isAlive, "$name must complete promptly")
            failure.get()?.let { throw it }
        }

        private fun assertExecDenied(context: String) {
            val thrown = assertThrows(IOException::class.java) {
                ProcessBuilder("/bin/true").start()
            }
            assertTrue(
                thrown.message.orEmpty().contains("Operation not permitted") || thrown.message.orEmpty().contains("error=1"),
                "Expected EPERM on $context, got: ${thrown.message}",
            )
        }

        private fun mixHash(value: Long): Long = (value * 0x9E3779B97F4A7C15UL.toLong()) ushr 16
    }

    object VirtualThreadRefusalMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val failure = AtomicReference<Throwable?>()
            val vt = Thread.ofVirtual().start {
                try {
                    assertThrows(IllegalStateException::class.java) {
                        ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT)
                    }
                    val status = Files.readAllLines(Path.of("/proc/self/status"))
                    assertTrue(
                        status.any { it.trim() == "Seccomp:\t0" || it.trim() == "Seccomp: 0" || it.startsWith("Seccomp:\t0") },
                        "Virtual thread refusal must not install a filter: ${status.filter { it.startsWith("Seccomp:") }}",
                    )
                } catch (caught: Throwable) {
                    failure.set(caught)
                }
            }
            vt.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
            assertTrue(!vt.isAlive)
            failure.get()?.let { throw it }
        }
    }

    private companion object {
        const val WAIT_SECONDS = 5L
        const val JIT_WARMUP_ITERATIONS = 20_000

        fun readSeccompMode(tid: Int): Int {
            val line = Files
                .readAllLines(Path.of("/proc/self/task/$tid/status"))
                .first { it.startsWith("Seccomp:") }
            return line.substringAfter(':').trim().toInt()
        }
    }
}
