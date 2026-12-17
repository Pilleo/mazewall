package io.mazewall.profiler.collector
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.platform.engine.*
import io.mazewall.platform.lifecycle.TestProcessLauncher
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class StraceProcessTreeTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `interruption terminates descendants and preserves interrupt status`() {
        val process = TestProcessLauncher.startDiscarded(ProcessBuilder("sh", "-c", "sh -c 'trap \"\" TERM; while :; do :; done' & wait"))
        val child = awaitDescendant(process)
        val interrupted = AtomicBoolean()
        val waiter = Thread {
            try {
                StraceProcessTree.await(process, Duration.ofSeconds(30), "test process")
            } catch (_: InterruptedException) {
                interrupted.set(Thread.currentThread().isInterrupted)
            }
        }
        waiter.start()
        try {
            waiter.interrupt()
            waiter.join(5_000)

            assertFalse(waiter.isAlive)
            assertTrue(interrupted.get())
            assertFalse(process.isAlive)
            assertFalse(child.isAlive, "captured TERM-resistant child must be killed after reparenting")
        } finally {
            child.destroyForcibly()
            process.destroyForcibly()
            TestProcessLauncher.closeStreams(process)
            waiter.interrupt()
            waiter.join(5_000)
        }
    }

    private fun awaitDescendant(process: Process): ProcessHandle {
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while (System.nanoTime() < deadline) {
            process
                .toHandle()
                .descendants()
                .findFirst()
                .orElse(null)
                ?.let { return it }
            Thread.onSpinWait()
        }
        error("child process did not start")
    }

    @Test
    fun `terminate kills late grandchild spawned inside TERM handler without leaking`() {
        val readyFile = tempDir.resolve("ready")
        val childPidFile = tempDir.resolve("late-child.pid")
        val script =
            """
            trap 'sleep 12 </dev/null >/dev/null 2>&1 & echo "${'$'}!" > "${'$'}2"; exit 0' TERM
            echo ready > "${'$'}1"
            while :; do :; done
            """.trimIndent()
        val owned =
            StraceProcessTree.start(
                listOf("sh", "-c", script, "sh", readyFile.toString(), childPidFile.toString()),
            )
        var grandchildPid: Long? = null
        try {
            awaitFileNonEmpty(readyFile)
            StraceProcessTree.terminate(owned)
            assertFalse(owned.process.isAlive)
            val pidText = awaitFileNonEmpty(childPidFile).trim()
            grandchildPid = pidText.toLong()
            val aliveAfterTerminate =
                ProcessHandle.of(grandchildPid).map(ProcessHandle::isAlive).orElse(false)
            assertFalse(aliveAfterTerminate, "Late grandchild PID $grandchildPid spawned in TERM trap must be terminated")
        } finally {
            grandchildPid?.let { pid -> ProcessHandle.of(pid).ifPresent { it.destroyForcibly() } }
            owned.process.destroyForcibly()
            TestProcessLauncher.closeStreams(owned.process)
        }
    }

    @Test
    fun `terminate retires background child in owned process group even after parent-first exit`() {
        val childPidFile = tempDir.resolve("bg-child.pid")
        val owned =
            StraceProcessTree.start(
                listOf(
                    "sh",
                    "-c",
                    "sleep 12 </dev/null >/dev/null 2>&1 & echo \"${'$'}!\" > \"${'$'}1\"",
                    "sh",
                    childPidFile.toString(),
                ),
            )
        var bgPid: Long? = null
        try {
            val pidText = awaitFileNonEmpty(childPidFile).trim()
            bgPid = pidText.toLong()
            awaitProcessExit(owned.process)
            assertFalse(owned.process.isAlive)
            val bgHandle = ProcessHandle.of(bgPid).orElse(null)
            assertNotNull(bgHandle)
            assertTrue(bgHandle.isAlive, "Background child must still be running after parent-first exit")

            StraceProcessTree.terminate(owned)
            val aliveAfter = ProcessHandle.of(bgPid).map(ProcessHandle::isAlive).orElse(false)
            assertFalse(aliveAfter, "Owned process group termination must retire background child after parent-first exit")
        } finally {
            bgPid?.let { pid -> ProcessHandle.of(pid).ifPresent { it.destroyForcibly() } }
            owned.process.destroyForcibly()
            TestProcessLauncher.closeStreams(owned.process)
        }
    }

    @Test
    fun `terminate throws bounded incomplete error when owned group does not retire and never signals caller pgid`() {
        val realProcess = LinuxNative.snapshot().process
        val callerPgid = (realProcess.getpgrp() as LinuxNative.SyscallResult.Success).value.toInt()
        val fakePgid = callerPgid + 10_000
        val signaledTargets = CopyOnWriteArrayList<Int>()
        val process =
            TestProcessLauncher.startDiscarded(
                ProcessBuilder("sh", "-c", "sleep 12 </dev/null >/dev/null 2>&1"),
            )
        val owned = OwnedStraceProcess(process, fakePgid)
        val mockProcess =
            object : NativeProcess by realProcess {
                override fun getpgrp(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    return LinuxNative.SyscallResult.Success(callerPgid.toLong())
                }

                override fun kill(
                    pidOrNegPgid: Int,
                    signal: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    signaledTargets += pidOrNegPgid
                    if (signal == 0) {
                        return LinuxNative.SyscallResult.Success(0L)
                    }
                    return LinuxNative.SyscallResult.Success(0L)
                }
            }
        val mockEngine =
            object : NativeEngine by MockNativeEngine() {
                override val process: NativeProcess = mockProcess
            }

        Thread.currentThread().interrupt()
        try {
            val failure =
                assertFailsWith<IllegalStateException> {
                    StraceProcessTree.terminate(owned, mockEngine, Duration.ofMillis(80))
                }
            assertTrue(Thread.interrupted(), "Caller interrupt flag must be restored across termination failure")
            assertTrue(failure.message?.contains("did not retire") == true)
            assertFalse(callerPgid in signaledTargets || -callerPgid in signaledTargets)
            assertTrue(-fakePgid in signaledTargets)
        } finally {
            Thread.interrupted()
            process.destroyForcibly()
            process.waitFor()
            TestProcessLauncher.closeStreams(process)
        }
    }

    private fun awaitFileNonEmpty(path: Path): String {
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while (System.nanoTime() < deadline) {
            if (Files.exists(path)) {
                val content = Files.readString(path)
                if (content.isNotBlank()) return content
            }
            LockSupport.parkNanos(1_000_000L)
        }
        error("File $path remained empty")
    }

    private fun awaitProcessExit(process: Process) {
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while (System.nanoTime() < deadline) {
            if (!process.isAlive) return
            LockSupport.parkNanos(1_000_000L)
        }
        error("Process ${process.pid()} did not exit")
    }
}
