package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.jvmtiebpf.agent.JvmtiOnlyProfiler
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import dev.mazewall.profiler.jvmtiebpf.attribution.BoundaryEventFile
import dev.mazewall.profiler.jvmtiebpf.attribution.ExecutionContext
import dev.mazewall.profiler.jvmtiebpf.attribution.ExecutionId
import dev.mazewall.profiler.jvmtiebpf.attribution.ExecutionKind
import dev.mazewall.profiler.jvmtiebpf.attribution.InvocationDefinition
import dev.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrame
import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import dev.mazewall.profiler.jvmtiebpf.attribution.OpenBoundaryFile
import dev.mazewall.profiler.jvmtiebpf.attribution.StackCaptureQuality
import dev.mazewall.profiler.jvmtiebpf.attribution.StackDefinition
import dev.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import dev.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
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
    fun `joinContents maps raf, unix domain sockaddr, transportProtocol, and execArgv`() {
        val stack =
            StackDefinition(
                stackTraceId = StackTraceId(1L),
                frames =
                    listOf(
                        ManagedFrame(
                            classLoaderIdentity = "app",
                            className = "com.example.App",
                            methodName = "run",
                            descriptor = "()V",
                            bytecodeLocation = 0L,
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
                    (1L..4L).map { id ->
                        InvocationDefinition(
                            invocationId = InvocationId(id),
                            parentInvocationId = null,
                            stackTraceId = StackTraceId(1L),
                            executionContext = exec,
                        )
                    },
                agentLosses = 0L,
                executions = listOf(exec),
            )
        val openBoundary =
            OpenBoundaryFile.Contents(
                header = OpenBoundaryFile.Header(0x4d5aL, 16, 1L, 1L, 1L, 1L, 0L, 0L, 0L, 0L, true, 100L),
                records =
                    listOf(
                        OpenBoundaryFile.Record(
                            commit = OpenBoundaryFile.Commit.RETURNED,
                            failures = OpenBoundaryFile.Failures(0),
                            invocationId = InvocationId(1L),
                            ordinal = 1L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 1L,
                            returnNanos = 2L,
                            flags = 0x42,
                            mode = 0x1b6,
                            result = 3,
                            path = "/tmp/raf.dat",
                            originalPresent = true,
                            executionId = ExecutionId(10L),
                            binding = OpenBoundaryFile.Binding.RAF_OPEN0,
                            dirfd = -100,
                        ),
                    ),
                unpublishedSlots = 0,
            )
        val boundaryEvents =
            BoundaryEventFile.Contents(
                header = BoundaryEventFile.Header(0x4d5aL, 16, 3L, 3L, 3L, 3L, 0L, 0L, 0L, 0L, true, 100L),
                records =
                    listOf(
                        BoundaryEventFile.Record(
                            commit = BoundaryEventFile.Commit.RETURNED,
                            failures = BoundaryEventFile.Failures(0),
                            invocationId = InvocationId(2L),
                            ordinal = 2L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 1L,
                            returnNanos = 2L,
                            executionId = ExecutionId(10L),
                            kind = BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0,
                            result = 0,
                            dirfd1 = -1,
                            dirfd2 = 0,
                            arg1 = 0,
                            addrFamily = BoundaryEventFile.FAMILY_UNIX,
                            addrBytes = ByteArray(0),
                            originalPresent = true,
                            path1 = "/tmp/ipc.sock",
                            path2 = null,
                        ),
                        BoundaryEventFile.Record(
                            commit = BoundaryEventFile.Commit.RETURNED,
                            failures = BoundaryEventFile.Failures(0),
                            invocationId = InvocationId(3L),
                            ordinal = 3L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 1L,
                            returnNanos = 2L,
                            executionId = ExecutionId(10L),
                            kind = BoundaryEventFile.Kind.NET_CONNECT0,
                            result = 0,
                            dirfd1 = -1,
                            dirfd2 = 2, // SOCK_DGRAM
                            arg1 = 5353,
                            addrFamily = BoundaryEventFile.FAMILY_IPV4,
                            addrBytes = byteArrayOf(127, 0, 0, 1),
                            originalPresent = true,
                            path1 = null,
                            path2 = null,
                        ),
                        BoundaryEventFile.Record(
                            commit = BoundaryEventFile.Commit.RETURNED,
                            failures = BoundaryEventFile.Failures(0),
                            invocationId = InvocationId(4L),
                            ordinal = 4L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 1L,
                            returnNanos = 2L,
                            executionId = ExecutionId(10L),
                            kind = BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC,
                            result = 42,
                            dirfd1 = -1,
                            dirfd2 = 1, // truncated
                            arg1 = 2,
                            addrFamily = BoundaryEventFile.FAMILY_NONE,
                            addrBytes = ByteArray(0),
                            originalPresent = true,
                            path1 = "/bin/echo",
                            path2 = null,
                            execArgs = listOf("echo"),
                            execArgsTruncated = true,
                        ),
                    ),
                unpublishedSlots = 0,
            )

        val collection = JvmtiOnlyProfiler.joinContents(definitions, openBoundary, Arch.AMD64, boundaryEvents)
        assertEquals(4, collection.events.size)

        val rafEvent = collection.events[0]
        assertEquals(Syscall.OPENAT.numberFor(Arch.AMD64), rafEvent.syscallNumber)
        assertEquals(listOf(-100L, 0L, 0x42L, 0x1b6L), rafEvent.args)

        val unixEvent = collection.events[1]
        assertEquals(Syscall.CONNECT.numberFor(Arch.AMD64), unixEvent.syscallNumber)
        val unixSock = unixEvent.operand as CapturedOperand.SockAddr
        assertEquals(2 + "/tmp/ipc.sock".length + 1, unixSock.originalLength)
        assertFalse(unixSock.readFailed)
        assertEquals(1, unixSock.bytes[0].toInt())

        val udpEvent = collection.events[2]
        assertEquals(ObservedTransportProtocol.UDP, udpEvent.transportProtocol)

        val execEvent = collection.events[3]
        assertEquals(listOf("/bin/echo", "echo", "[⋯⋯]"), execEvent.execArgv)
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
