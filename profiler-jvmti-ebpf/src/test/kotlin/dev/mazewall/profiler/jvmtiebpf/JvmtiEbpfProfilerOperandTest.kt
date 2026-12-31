package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.PathResolutionFailure
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.jvmtiebpf.agent.AgentCollection
import dev.mazewall.profiler.jvmtiebpf.agent.AgentEvent
import dev.mazewall.profiler.jvmtiebpf.agent.AgentFrame
import dev.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
import dev.mazewall.profiler.jvmtiebpf.api.AgentCommandRunner
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.profiler.jvmtiebpf.attribution.AttributionStatus
import dev.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import dev.mazewall.profiler.jvmtiebpf.attribution.ProcessIncarnationId
import dev.mazewall.profiler.jvmtiebpf.attribution.ResolutionStatus
import dev.mazewall.profiler.jvmtiebpf.attribution.ResolvedSyscall
import dev.mazewall.profiler.jvmtiebpf.attribution.SyscallAttribution
import dev.mazewall.profiler.jvmtiebpf.attribution.TaskIdentity
import dev.mazewall.profiler.jvmtiebpf.attribution.TaskLifetimeId
import dev.mazewall.profiler.jvmtiebpf.daemon.TierEEventJsonl
import dev.mazewall.profiler.jvmtiebpf.daemon.TierERegisteredTarget
import dev.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path

class JvmtiEbpfProfilerOperandTest {
    private val frame = listOf(AgentFrame("com.example.App", "run", "()V", 0L, ManagedFrameKind.JAVA))

    @Test
    fun `maps kernel operands into typed events and BillOfBehavior while keeping incomplete`() {
        val ipv4 = byteArrayOf(2, 0, 0x1F, 0x90.toByte(), 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        val events =
            listOf(
                AgentEvent(257, 1, listOf(-100L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.Path("/etc/read.cfg", false, false)),
                AgentEvent(257, 1, listOf(-100L, 0L, 0x41L, 0x1A4L, 0L, 0L), frame, CapturedOperand.Path("/tmp/write.log", false, false)),
                AgentEvent(257, 1, listOf(-100L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.Path("/etc/trunc", true, false)),
                AgentEvent(437, 1, listOf(-100L, 0L, 0L, 24L, 0L, 0L), frame, CapturedOperand.OpenAt2("/tmp/how.txt", false, false, 1L, 0L, 0L, 24L, false)),
                AgentEvent(59, 1, listOf(0L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.Path("/bin/echo", false, false)),
                AgentEvent(
                    264,
                    1,
                    listOf(-100L, 0L, -100L, 0L, 0L, 0L),
                    frame,
                    CapturedOperand.TwoPaths(
                        CapturedOperand.Path("/tmp/old", false, false),
                        CapturedOperand.Path("/tmp/new", false, false),
                    ),
                ),
                AgentEvent(42, 1, listOf(3L, 0L, 16L, 0L, 0L, 0L), frame, CapturedOperand.SockAddr(ipv4, 16, false, false)),
            )
        val runner = AgentCommandRunner { _, _, _ -> AgentRunOutcome(0, AgentCollection(events.size, events)) }
        val result =
            JvmtiEbpfProfiler
                .open(AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/defs.mzse")), runner)
                .use { it.profileCommand(listOf("java", "-version")) }

        assertFalse(result.coverage.complete)
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }

        val bob = result.behavior
        assertTrue(bob.opens.contains("/etc/read.cfg"), bob.opens.toString())
        assertTrue(bob.fsWritePaths.contains("/tmp/write.log"), bob.fsWritePaths.toString())
        assertTrue(bob.fsWritePaths.contains("/tmp/how.txt"), bob.fsWritePaths.toString())
        assertTrue(bob.fsWritePaths.contains("/tmp/old"), bob.fsWritePaths.toString())
        assertTrue(bob.fsWritePaths.contains("/tmp/new"), bob.fsWritePaths.toString())
        assertFalse(bob.opens.contains("/etc/trunc"))
        assertTrue(bob.execs.contains("/bin/echo"), bob.execs.toString())
        assertTrue(bob.connects.contains(NetworkEndpoint("127.0.0.1", 8080)), bob.connects.toString())

        val keys = result.stackProfile.keys
        assertTrue(keys.any { it is TraceEvent.Open && it.path == "/etc/read.cfg" })
        assertTrue(keys.any { it is TraceEvent.Open && it.syscallName == "OPENAT2" && it.path == "/tmp/how.txt" })
        assertTrue(keys.any { it is TraceEvent.Exec && it.path == "/bin/echo" })
        assertTrue(keys.any { it is TraceEvent.FsMutation && it.paths == listOf("/tmp/old", "/tmp/new") })
        assertTrue(keys.any { it is TraceEvent.Generic && it.syscallName == "OPENAT" && it.pathResolution is PathResolution.Failed })
    }

    @Test
    fun `missing or unknown operand on path syscall fails closed`() {
        val events =
            listOf(
                AgentEvent(257, 1, listOf(-100L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.None),
                AgentEvent(257, 1, listOf(-100L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.Unknown(99, 1)),
            )
        val runner = AgentCommandRunner { _, _, _ -> AgentRunOutcome(0, AgentCollection(events.size, events)) }
        val result =
            JvmtiEbpfProfiler
                .open(AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/defs.mzse")), runner)
                .use { it.profileCommand(listOf("java", "-version")) }

        assertTrue(result.behavior.opens.isEmpty())
        assertTrue(result.stackProfile.keys.all { it.pathResolution is PathResolution.Failed })
    }

    @Test
    fun `relative path operand is classified as DirFdUnresolved and serializes cleanly`() {
        val events =
            listOf(
                AgentEvent(257, 1, listOf(4L, 0L, 0L, 0L, 0L, 0L), frame, CapturedOperand.Path("allowed.txt", false, false)),
            )
        val runner = AgentCommandRunner { _, _, _ -> AgentRunOutcome(0, AgentCollection(events.size, events)) }
        val result =
            JvmtiEbpfProfiler
                .open(AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/defs.mzse")), runner)
                .use { it.profileCommand(listOf("java", "-version")) }

        assertTrue(result.behavior.opens.isEmpty())
        assertFalse(result.coverage.complete)
        val event = result.stackProfile.keys.single()
        assertEquals("OPENAT", event.syscallName)
        val failed = event.pathResolution as PathResolution.Failed
        assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, failed.failures.single().reason)
        val json = result.toProfileDocumentJson()
        assertTrue(json.contains("\"OPENAT\""), json)
        assertFalse(json.contains("\"allowed.txt\""), json)
    }

    @Test
    fun `TierEEventJsonl emits operand object only when present`() {
        val target =
            TierERegisteredTarget(
                registrationId = "reg-1",
                pid = 100,
                sessionTag = 7,
                processIncarnation = 200L,
                markerPath = Path.of("/opt/agent.so"),
                markerOffset = 16L,
                artifactFileName = "defs.mzse",
            )
        val task = TaskIdentity.from(ProcessIncarnationId(200L), 100, TaskLifetimeId(0))
        val plain =
            ResolvedSyscall(
                observation = SyscallAttribution(task, 1L, 257, List(6) { 0L }, InvocationId(1L), AttributionStatus.PENDING_DICTIONARY, 0, 50uL, 100u),
                stackDefinition = null,
                resolutionStatus = ResolutionStatus.DICTIONARY_UNRESOLVED,
            )
        val withOp =
            ResolvedSyscall(
                observation = plain.observation.copy(operand = CapturedOperand.Path("/etc/passwd", false, false)),
                stackDefinition = null,
                resolutionStatus = ResolutionStatus.DICTIONARY_UNRESOLVED,
            )
        val plainJson = TierEEventJsonl.event(target, 1, plain)
        val opJson = TierEEventJsonl.event(target, 2, withOp)
        assertFalse(plainJson.contains("\"operand\""), plainJson)
        assertTrue(opJson.contains("\"operand\":{\"kind\":\"path\",\"path\":\"/etc/passwd\""), opJson)
        assertEquals(false, opJson.contains("\"policy_eligibility\":true"))
    }
}
