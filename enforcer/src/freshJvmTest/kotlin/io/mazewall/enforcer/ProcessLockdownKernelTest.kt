package io.mazewall.enforcer

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertIs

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

    @Test
    fun `NATIVE_IMAGE ProcessLockdown denies PROT_EXEC mmap and mprotect plus execve while rejecting HOTSPOT_JIT relaxation`() {
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            NativeImageProbeMain::class.java.name,
            listOf("-Xint"),
        )
    }

    object SubprocessMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val preset = ProcessLockdown.Preset.valueOf(args.single())
            val preReady = CountDownLatch(1)
            val installed = CountDownLatch(1)
            val installedDepth = AtomicInteger(0)
            val preTid = AtomicInteger(-1)
            val workerFailure = AtomicReference<Throwable?>()

            val preExisting = Thread.ofPlatform().name("pre-lockdown-worker").start {
                try {
                    val tid = LinuxNative.process.gettid().value
                    preTid.set(tid)
                    val before = readTaskSeccompStatus(tid)
                    preReady.countDown()
                    check(installed.await(WAIT_SECONDS, TimeUnit.SECONDS)) { "Timed out waiting for install" }
                    val after = readTaskSeccompStatus(tid)
                    assertEquals(2, after.mode, "TSYNC must leave pre-existing thread in seccomp filter mode")
                    assertEquals(
                        before.filters + installedDepth.get(),
                        after.filters,
                        "TSYNC must install seccomp filter(s) on pre-existing thread (before=$before, after=$after)",
                    )
                    assertExecDenied("pre-existing platform thread")
                } catch (failure: Throwable) {
                    workerFailure.compareAndSet(null, failure)
                }
            }

            assertTrue(preReady.await(WAIT_SECONDS, TimeUnit.SECONDS))
            val first = ProcessLockdown.install(preset, RuntimeProfile.HOTSPOT_JIT)
            assertTrue(first.filterDepth >= 1, "Installed filter depth must be positive for $preset")
            installedDepth.set(first.filterDepth)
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

            if (preset == ProcessLockdown.Preset.MAZEWALL_STRICT) {
                assertCloneDenied(SIGCHLD_SIGNAL, "clone(SIGCHLD)")
                assertCloneDenied(CLONE_THREAD or CLONE_NEWUSER, "clone(CLONE_THREAD | CLONE_NEWUSER)")
            }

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

        private fun assertCloneDenied(
            flags: Long,
            label: String,
        ) {
            val arch = Arch.current()
            val result =
                LinuxNative.raw.syscall(
                    arch[Syscall.CLONE].toLong(),
                    NativeArg.LongArg(flags),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                )
            if (result is LinuxNative.SyscallResult.Success<Long, *> && result.value == 0L) {
                Runtime.getRuntime().halt(99)
            }
            val err = assertIs<LinuxNative.SyscallResult.Error<*>>(result, "$label must fail with EPERM")
            assertEquals(NativeConstants.EPERM, err.errno, "$label errno mismatch")
        }

        private fun mixHash(value: Long): Long = (value * 0x9E3779B97F4A7C15UL.toLong()) ushr 16
    }

    object VirtualThreadRefusalMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val beforeProcess = readSeccompStatus(Path.of("/proc/self/status"))
            val failure = AtomicReference<Throwable?>()
            val vt = Thread.ofVirtual().start {
                try {
                    assertThrows(IllegalStateException::class.java) {
                        ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT)
                    }
                    val afterProcess = readSeccompStatus(Path.of("/proc/self/status"))
                    assertEquals(
                        beforeProcess,
                        afterProcess,
                        "Virtual thread refusal must not install a filter (before=$beforeProcess, after=$afterProcess)",
                    )
                    for ((tid, taskStatus) in readAllTaskSeccompStatuses()) {
                        assertEquals(
                            beforeProcess,
                            taskStatus,
                            "Virtual thread refusal must not install a filter on thread $tid (before=$beforeProcess, after=$taskStatus)",
                        )
                    }
                } catch (caught: Throwable) {
                    failure.set(caught)
                }
            }
            vt.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
            assertTrue(!vt.isAlive)
            failure.get()?.let { throw it }
        }
    }

    object NativeImageProbeMain {
        private const val PAGE_BYTES = 4096L
        private const val PROT_READ = 1L
        private const val PROT_WRITE = 2L
        private const val PROT_EXEC = 4L
        private const val MAP_PRIVATE = 2L
        private const val MAP_ANONYMOUS = 0x20L

        @JvmStatic
        fun main(args: Array<String>) {
            val arch = Arch.current()
            val rwResult =
                LinuxNative.raw.syscall(
                    arch[Syscall.MMAP].toLong(),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(PAGE_BYTES),
                    NativeArg.LongArg(PROT_READ or PROT_WRITE),
                    NativeArg.LongArg(MAP_PRIVATE or MAP_ANONYMOUS),
                    NativeArg.LongArg(-1L),
                    NativeArg.LongArg(0L),
                )
            val rwPage = assertIs<LinuxNative.SyscallResult.Success<Long, *>>(rwResult, "Pre-install RW mmap must succeed").value
            assertTrue(rwPage != 0L)

            val echo = ProcessBuilder("/bin/echo", "pre-native-image").start()
            assertEquals(0, echo.waitFor())
            assertThrows(IOException::class.java) {
                ProcessBuilder("/nonexistent-mazewall-prewarm").start()
            }

            try {
                val installation = ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL, RuntimeProfile.NATIVE_IMAGE)
                assertEquals(1, installation.filterDepth)

                val execMmap =
                    LinuxNative.raw.syscall(
                        arch[Syscall.MMAP].toLong(),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(PAGE_BYTES),
                        NativeArg.LongArg(PROT_READ or PROT_EXEC),
                        NativeArg.LongArg(MAP_PRIVATE or MAP_ANONYMOUS),
                        NativeArg.LongArg(-1L),
                        NativeArg.LongArg(0L),
                    )
                val execMmapErr = assertIs<LinuxNative.SyscallResult.Error<*>>(execMmap, "mmap(PROT_EXEC) must fail")
                assertEquals(NativeConstants.EPERM, execMmapErr.errno)

                val execMprotect =
                    LinuxNative.raw.syscall(
                        arch[Syscall.MPROTECT].toLong(),
                        NativeArg.LongArg(rwPage),
                        NativeArg.LongArg(PAGE_BYTES),
                        NativeArg.LongArg(PROT_READ or PROT_EXEC),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                    )
                val execMprotectErr = assertIs<LinuxNative.SyscallResult.Error<*>>(execMprotect, "mprotect(PROT_EXEC) must fail")
                assertEquals(NativeConstants.EPERM, execMprotectErr.errno)

                val execFailure =
                    assertThrows(IOException::class.java) {
                        ProcessBuilder("/bin/true").start()
                    }
                val messages =
                    generateSequence<Throwable>(execFailure) { it.cause }
                        .mapNotNull { it.message }
                        .toList()
                assertTrue(
                    messages.any { msg ->
                        msg.contains("Operation not permitted", ignoreCase = true) ||
                            ERRNO_EPERM_PATTERN.containsMatchIn(msg)
                    },
                    "Expected EPERM in cause chain: $messages",
                )

                assertThrows(IllegalStateException::class.java) {
                    ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT)
                }
            } finally {
                LinuxNative.raw.syscall(
                    arch[Syscall.MUNMAP].toLong(),
                    NativeArg.LongArg(rwPage),
                    NativeArg.LongArg(PAGE_BYTES),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                )
            }
        }
    }

    private companion object {
        const val WAIT_SECONDS = 5L
        const val JIT_WARMUP_ITERATIONS = 20_000
        const val SIGCHLD_SIGNAL = 17L
        const val CLONE_THREAD = 0x00010000L
        const val CLONE_NEWUSER = 0x10000000L
        val ERRNO_EPERM_PATTERN = Regex("""\b(?:error|errno)[=:]\s*1\b""")

        data class SeccompStatus(
            val mode: Int,
            val filters: Int,
        )

        fun readSeccompStatus(statusPath: Path): SeccompStatus {
            val lines = Files.readAllLines(statusPath)
            val mode =
                lines
                    .first { it.startsWith("Seccomp:") }
                    .substringAfter(':')
                    .trim()
                    .toInt()
            val filters =
                lines
                    .first { it.startsWith("Seccomp_filters:") }
                    .substringAfter(':')
                    .trim()
                    .toInt()
            return SeccompStatus(mode = mode, filters = filters)
        }

        fun readTaskSeccompStatus(tid: Int): SeccompStatus = readSeccompStatus(Path.of("/proc/self/task/$tid/status"))

        fun readAllTaskSeccompStatuses(): Map<String, SeccompStatus> {
            val statuses = LinkedHashMap<String, SeccompStatus>()
            Files.list(Path.of("/proc/self/task")).use { tasks ->
                for (taskDir in tasks) {
                    val tid = taskDir.fileName.toString()
                    try {
                        statuses[tid] = readSeccompStatus(taskDir.resolve("status"))
                    } catch (_: NoSuchFileException) {
                        // Short-lived helper thread exited during traversal.
                    }
                }
            }
            return statuses
        }
    }
}
