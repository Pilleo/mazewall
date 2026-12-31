package dev.mazewall.demo.agent

import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class OwnedProcessRunnerTest {
    @Test
    fun `pump executor construction failure retires the launched child`() {
        val sentinel = IllegalStateException("pump executor construction failed")
        val child = ProcessBuilder("sleep", "60").start()
        try {
            val result = OwnedProcessRunner.run(listOf("sleep", "60"), Duration.ofSeconds(5), { child }, { throw sentinel })
            assertSame(sentinel, assertIs<ProcessOutcome.InfrastructureFailure>(result).cause)
            assertFalse(child.isAlive)
        } finally {
            child.destroyForcibly()
            assertTrue(child.waitFor(5, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `fatal pump start failure retires the child and acquired executor`() {
        val sentinel = LinkageError("pump worker startup failed")
        val child = ProcessBuilder("sleep", "60").start()
        val executor = Executors.newSingleThreadExecutor { throw sentinel }
        try {
            val result = assertFailsWith<LinkageError> {
                OwnedProcessRunner.run(listOf("sleep", "60"), Duration.ofSeconds(5), { child }, { executor })
            }
            assertSame(sentinel, result)
            assertFalse(child.isAlive)
            assertTrue(executor.isTerminated)
        } finally {
            executor.shutdownNow()
            child.destroyForcibly()
            assertTrue(child.waitFor(5, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `stderr-heavy child cannot block process completion`() {
        val outcome = OwnedProcessRunner.run(
            listOf("sh", "-c", "head -c 1048576 /dev/zero >&2; printf completed"),
            Duration.ofSeconds(5),
        )

        val completed = assertIs<ProcessOutcome.Completed>(outcome)
        assertTrue(completed.output.length < 70_000, "captured diagnostics must remain bounded")
    }

    @Test
    fun `timeout terminates descendants and parent`() {
        val fixture = Files.createTempDirectory("agent-process-timeout-")
        try {
            val childPidFile = fixture.resolve("child.pid")
            val outcome = OwnedProcessRunner.run(
                listOf("sh", "-c", "sleep 120 & echo \$! > '${childPidFile}'; wait"),
                Duration.ofMillis(300),
            )

            assertIs<ProcessOutcome.TimedOut>(outcome)
            val childPid = Files.readString(childPidFile).trim().toLong()
            assertProcessStops(childPid)
        } finally {
            fixture.toFile().deleteRecursively()
        }
    }

    @Test
    fun `interruption terminates descendants and preserves caller interrupt status`() {
        val fixture = Files.createTempDirectory("agent-process-interrupt-")
        try {
            val childPidFile = fixture.resolve("child.pid")
            val outcome = AtomicReference<ProcessOutcome>()
            val interrupted = AtomicBoolean()
            val caller = Thread.ofPlatform().start {
                outcome.set(
                    OwnedProcessRunner.run(
                        listOf("sh", "-c", "sleep 120 & echo \$! > '${childPidFile}'; wait"),
                        Duration.ofSeconds(30),
                    ),
                )
                interrupted.set(Thread.currentThread().isInterrupted)
            }
            waitForFile(childPidFile)

            caller.interrupt()
            caller.join(5_000)

            assertFalse(caller.isAlive, "interrupted process owner did not terminate")
            assertIs<ProcessOutcome.Interrupted>(outcome.get())
            assertTrue(interrupted.get(), "interrupt status was not restored")
            assertProcessStops(Files.readString(childPidFile).trim().toLong())
        } finally {
            fixture.toFile().deleteRecursively()
        }
    }

    @Test
    fun `interrupted tool call cancels accepted work before fixture cleanup`() {
        val fixture = Files.createTempDirectory("agent-tool-interrupt-")
        try {
            val childPid = fixture.resolve("child.pid")
            val started = fixture.resolve("started")
            val armed = fixture.resolve("armed")
            val lateWrite = fixture.resolve("late-write")
            val tools = AgentTools(null, fixture.toFile())
            val caller = Thread.ofPlatform().start {
                runCatching {
                    tools.executeDataAnalysis(
                        "(exec sh -c \"printf '%s\\n' \$\$ > '${childPid}'; touch '${started}'; while :; do sleep 0.1; test -f '${armed}' && touch '${lateWrite}'; done\") & wait",
                    )
                }
            }
            waitForFile(started)

            caller.interrupt()
            caller.join(5_000)
            tools.shutdown()
            Files.writeString(armed, "go")
            assertProcessStops(Files.readString(childPid).trim().toLong())
            Thread.sleep(300)

            assertFalse(caller.isAlive)
            assertFalse(Files.exists(lateWrite), "cancelled process wrote after tool cleanup")
        } finally {
            fixture.toFile().deleteRecursively()
        }
    }

    private fun waitForFile(path: java.nio.file.Path) {
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while (!Files.exists(path) && System.nanoTime() < deadline) {
            Thread.sleep(10)
        }
        assertTrue(Files.exists(path), "child did not publish its lifecycle fixture")
    }

    private fun assertProcessStops(pid: Long) {
        val deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos()
        while (ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false) && System.nanoTime() < deadline) {
            Thread.sleep(10)
        }
        assertFalse(ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false), "descendant $pid remained alive")
    }
}
