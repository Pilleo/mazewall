package io.mazewall.profiler.jvmtiebpf

import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.jvmtiebpf.agent.JvmtiOnlyProfiler
import io.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionContext
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionId
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionKind
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import io.mazewall.profiler.jvmtiebpf.attribution.ManagedFrame
import io.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import io.mazewall.profiler.jvmtiebpf.attribution.OpenBoundaryFile
import io.mazewall.profiler.jvmtiebpf.attribution.StackCaptureQuality
import io.mazewall.profiler.jvmtiebpf.attribution.StackDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import io.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class JvmtiOnlyProfilerTest {
    @Test
    fun `agentPathArgument emits unprivileged MZOB and MZSE options without ready-gate`() {
        val argument =
            JvmtiOnlyProfiler.agentPathArgument(
                agentLibrary = Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                definitions = Path.of("/tmp/run/definitions.mzse"),
                openBoundary = Path.of("/tmp/run/definitions.mzse.mzob"),
            )
        assertTrue(argument.contains("session=4d5a"))
        assertTrue(argument.contains("session-bound-definitions"))
        assertTrue(argument.contains("definitions=/tmp/run/definitions.mzse"))
        assertTrue(argument.contains("open-boundary=/tmp/run/definitions.mzse.mzob"))
        assertTrue(argument.contains("mode=full-stream"))
        assertTrue(argument.contains("capture-profile=jdk25-unix-openat0"))
        assertFalse(argument.contains("ready-gate="))
        assertEquals(AgentCollectionMode.JVMTI_EBPF, AgentOptions(Path.of("/opt/agent.so")).collectionMode)
    }

    @Test
    fun `joinContents matches strictly by invocation id and folds all losses`() {
        val stack =
            StackDefinition(
                stackTraceId = StackTraceId(1L),
                frames =
                    listOf(
                        ManagedFrame(
                            classLoaderIdentity = "app",
                            className = "com.example.App",
                            methodName = "readSecret",
                            descriptor = "(Ljava/lang/String;)Ljava/lang/String;",
                            bytecodeLocation = 12L,
                            kind = ManagedFrameKind.JAVA,
                        ),
                    ),
                captureQuality = StackCaptureQuality.COMPLETE,
            )
        val exec = ExecutionContext(ExecutionId(10L), ExecutionKind.PLATFORM)
        val definitions =
            AgentDefinitionFile.Contents(
                stacks = listOf(stack),
                invocations =
                    listOf(
                        InvocationDefinition(
                            invocationId = InvocationId(42L),
                            parentInvocationId = null,
                            stackTraceId = StackTraceId(1L),
                            executionContext = exec,
                        ),
                    ),
                agentLosses = 3L,
                executions = listOf(exec),
            )
        val openBoundary =
            OpenBoundaryFile.Contents(
                header =
                    OpenBoundaryFile.Header(
                        session = 0x4d5aL,
                        capacity = 16,
                        attempted = 5L,
                        reserved = 4L,
                        entered = 2L,
                        returned = 2L,
                        overflow = 2L,
                        clockFailures = 1L,
                        inputFailures = 1L,
                        identityFailures = 1L,
                        producerClosed = true,
                        pid = 100L,
                    ),
                records =
                    listOf(
                        OpenBoundaryFile.Record(
                            commit = OpenBoundaryFile.Commit.RETURNED,
                            failures = OpenBoundaryFile.Failures(0),
                            invocationId = InvocationId(42L),
                            ordinal = 1L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 999999L,
                            returnNanos = 1000000L,
                            flags = 0,
                            mode = 0,
                            result = 5,
                            path = "/tmp/matched.txt",
                            originalPresent = true,
                            executionId = ExecutionId(10L),
                            binding = OpenBoundaryFile.Binding.OPENAT0,
                            dirfd = -100,
                        ),
                        OpenBoundaryFile.Record(
                            commit = OpenBoundaryFile.Commit.RETURNED,
                            failures = OpenBoundaryFile.Failures(0),
                            invocationId = InvocationId(99L),
                            ordinal = 2L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 999999L,
                            returnNanos = 1000000L,
                            flags = 0,
                            mode = 0,
                            result = 6,
                            path = "/tmp/unmatched.txt",
                            originalPresent = true,
                            executionId = ExecutionId(10L),
                            binding = OpenBoundaryFile.Binding.OPENAT0,
                            dirfd = -100,
                        ),
                    ),
                unpublishedSlots = 2,
            )

        val collection = JvmtiOnlyProfiler.joinContents(definitions, openBoundary, Arch.AMD64)
        assertEquals(1, collection.resolvedSyscalls)
        assertEquals(1, collection.events.size)
        val event = collection.events.single()
        assertEquals(Syscall.OPENAT.numberFor(Arch.AMD64), event.syscallNumber)
        assertEquals(CapturedOperand.Path("/tmp/matched.txt", truncated = false, readFailed = false), event.operand)
        assertEquals("com.example.App", event.frames.single().className)
        assertEquals("(Ljava/lang/String;)Ljava/lang/String;", event.frames.single().descriptor)
        assertEquals(12L, event.frames.single().bytecodeLocation)
        // agentLosses(3) + overflow(2) + clock(1) + input(1) + identity(1) + unpublished(2) + unmatched(1) = 11
        assertEquals(11L, collection.agentLosses)
        assertEquals(0L, collection.kernelLosses)
    }

    @Test
    fun `agentPathArgument includes boundary-events when requested`() {
        val argument =
            JvmtiOnlyProfiler.agentPathArgument(
                agentLibrary = Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                definitions = Path.of("/tmp/run/definitions.mzse"),
                openBoundary = Path.of("/tmp/run/definitions.mzse.mzob"),
                boundaryEvents = Path.of("/tmp/run/definitions.mzse.mzbe"),
            )
        assertTrue(argument.contains("boundary-events=/tmp/run/definitions.mzse.mzbe"))
        assertTrue(argument.contains("open-boundary=/tmp/run/definitions.mzse.mzob"))
    }

    @Test
    fun `awaitProcess terminates child on timeout and throws`() {
        val process = ProcessBuilder("/bin/sh", "-c", "sleep 60").start()
        try {
            val failure =
                assertThrows(IllegalStateException::class.java) {
                    JvmtiOnlyProfiler.awaitProcess(process, Duration.ofMillis(100))
                }
            assertTrue(failure.message.orEmpty().contains("timed out"))
            assertFalse(process.isAlive, "timed-out child process must be forcibly terminated")
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    @Test
    fun `awaitProcess terminates child and preserves interrupt flag when interrupted`() {
        val process = ProcessBuilder("/bin/sh", "-c", "sleep 60").start()
        val started = CountDownLatch(1)
        val caught = AtomicReference<Throwable?>()
        val interruptedAfterCatch = AtomicBoolean(false)
        val waiter =
            Thread {
                started.countDown()
                try {
                    JvmtiOnlyProfiler.awaitProcess(process, Duration.ofSeconds(30))
                } catch (t: Throwable) {
                    caught.set(t)
                    interruptedAfterCatch.set(Thread.currentThread().isInterrupted)
                }
            }
        try {
            waiter.start()
            assertTrue(started.await(5, TimeUnit.SECONDS))
            Thread.sleep(50)
            waiter.interrupt()
            waiter.join(5_000)
            assertFalse(waiter.isAlive, "waiter thread should have exited promptly after interrupt")
            assertTrue(caught.get() is InterruptedException, "expected InterruptedException, got ${caught.get()}")
            assertTrue(interruptedAfterCatch.get(), "interrupt flag must be preserved after InterruptedException")
            assertFalse(process.isAlive, "interrupted child process must be forcibly terminated")
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }
}
