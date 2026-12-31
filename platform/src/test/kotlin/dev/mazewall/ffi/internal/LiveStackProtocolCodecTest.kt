package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.ClassToken
import dev.mazewall.platform.engine.CodeGeneration
import dev.mazewall.platform.engine.EnrolledClass
import dev.mazewall.platform.engine.EnrolledMethod
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationId
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.InvocationId
import dev.mazewall.platform.engine.LiveArgumentMatch
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveFailure
import dev.mazewall.platform.engine.LiveFailureReason
import dev.mazewall.platform.engine.LiveFailureStatus
import dev.mazewall.platform.engine.LiveFrame
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.LiveRead
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.MethodToken
import dev.mazewall.platform.engine.ProcessCookie
import dev.mazewall.platform.engine.ProcessIdentity
import dev.mazewall.platform.engine.ProcessStartTicks
import dev.mazewall.platform.engine.PublicationId
import dev.mazewall.platform.engine.TaskId
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.UnsupportedNativeStackContexts
import dev.mazewall.platform.engine.WorkerCapacity
import dev.mazewall.platform.engine.WorkerId
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.lang.foreign.Arena
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

class LiveStackProtocolCodecTest {
    private val process = ProcessIdentity(Pid(41), ProcessCookie(ULong.MAX_VALUE), ProcessStartTicks(1uL shl 63))

    @Test
    fun `deploymentProcess preserves unsigned identity fields and rejects invalid tuples`() {
        assertEquals(process, LiveStackProtocolCodec.deploymentProcess(longArrayOf(-1L, Long.MIN_VALUE, 41L)))
        assertAll(
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf()) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L)) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(0L, 2L, 41L)) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 0L, 41L)) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L, 0L)) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L, -1L)) } },
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L, Int.MAX_VALUE.toLong() + 1L)) } },
        )
    }

    @Test
    fun `header validates alignment, byte size, abi version, declared struct size, and status agreement`() {
        Arena.ofConfined().use { arena ->
            val backing = arena.allocate(LiveStackLayouts.receiptBytes.toLong() + 16L, 8)
            val valid = backing.asSlice(8, LiveStackLayouts.receiptBytes.toLong())
            valid.fill(0)
            valid.set(JAVA_INT, LiveStackLayouts.versionOffset, 1)
            valid.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.receiptBytes)
            valid.set(JAVA_INT, LiveStackLayouts.statusOffset, 0)
            valid.set(JAVA_INT, LiveStackLayouts.reasonOffset, 0)
            assertEquals(0, LiveStackProtocolCodec.header(valid, LiveStackLayouts.receiptBytes, 0))

            valid.set(JAVA_INT, LiveStackLayouts.versionOffset, 2)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.header(valid, LiveStackLayouts.receiptBytes, 0) }
            valid.set(JAVA_INT, LiveStackLayouts.versionOffset, 1)
            valid.set(JAVA_INT, LiveStackLayouts.statusOffset, 3)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.header(valid, LiveStackLayouts.receiptBytes, 0) }
            assertThrows<MalformedResult> { LiveStackProtocolCodec.header(backing.asSlice(9, LiveStackLayouts.receiptBytes.toLong()), LiveStackLayouts.receiptBytes, 0) }
            assertThrows<MalformedResult> { LiveStackProtocolCodec.header(backing.asSlice(8, LiveStackLayouts.receiptBytes.toLong() - 1L), LiveStackLayouts.receiptBytes, 0) }
        }
    }

    @Test
    fun `decodeMatchStatus distinguishes match, unavailable, malformed, and dirty reserved fields`() {
        Arena.ofConfined().use { arena ->
            val out = arena.allocate(LiveStackLayouts.matchResult)
            out.fill(0)
            out.set(JAVA_INT, LiveStackLayouts.versionOffset, 1)
            out.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.matchResultBytes)

            out.set(JAVA_INT, LiveStackLayouts.statusOffset, 1)
            assertEquals(LiveArgumentMatch.Match, LiveStackProtocolCodec.decodeMatchStatus(out, 1))

            out.set(JAVA_INT, LiveStackLayouts.statusOffset, 0)
            assertEquals(LiveArgumentMatch.Unavailable, LiveStackProtocolCodec.decodeMatchStatus(out, 0))

            out.set(JAVA_INT, LiveStackLayouts.statusOffset, 2)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.decodeMatchStatus(out, 2) }

            out.set(JAVA_INT, LiveStackLayouts.statusOffset, 1)
            out.set(JAVA_INT, LiveStackLayouts.matchResultReserved, 1)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.decodeMatchStatus(out, 1) }
        }
    }

    @Test
    fun `matchRequest zeros the entire match segment while encoding embedded request size as 88`() {
        val task = sampleTask()
        val snapshot = LiveSnapshot(
            task = task,
            invocation = InvocationId(8L),
            publication = PublicationId(9L),
            binding = LiveBinding.Openat0,
            frames = listOf(LiveFrame(MethodToken(7L), -1L)),
        )
        Arena.ofConfined().use { arena ->
            val request = LiveStackProtocolCodec.matchRequest(
                process = process,
                arena = arena,
                task = task,
                snapshot = snapshot,
                arguments = LiveMatchArguments.Openat0(-100, 0x1234L, 0x80000, 0x1ff),
            )
            assertEquals(LiveStackLayouts.matchRequestBytes.toLong(), request.byteSize())
            assertEquals(LiveStackLayouts.requestBytes, request.get(JAVA_INT, LiveStackLayouts.requestSize))
            assertEquals(0L, request.get(JAVA_LONG, LiveStackLayouts.matchRequestReserved))
            assertEquals(9L, request.get(JAVA_LONG, LiveStackLayouts.matchRequestExpectedPublication))
        }
    }

    @Test
    fun `decodeSnapshot rejects binding excluded by mask`() {
        val task = sampleTask()
        Arena.ofConfined().use { arena ->
            val output = arena.allocate(LiveStackLayouts.snapshot)
            output.fill(0)
            output.set(JAVA_INT, LiveStackLayouts.versionOffset, 1)
            output.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.snapshotBytes)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotCookie, process.cookie.value.toLong())
            output.set(JAVA_LONG, LiveStackLayouts.snapshotStartTicks, process.startTicks.value.toLong())
            output.set(JAVA_LONG, LiveStackLayouts.snapshotInstallation, task.worker.owner.installation.value)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotWorker, task.worker.worker.value)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotTask, task.task.value)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotGeneration, task.worker.enrollment.generation.value)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotInvocation, 8L)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotPublication, 9L)
            output.set(JAVA_INT, LiveStackLayouts.snapshotPid, process.pid.value)
            output.set(JAVA_INT, LiveStackLayouts.snapshotTid, task.worker.tid.value)
            output.set(JAVA_INT, LiveStackLayouts.snapshotBinding, 1)
            output.set(JAVA_INT, LiveStackLayouts.snapshotCount, 1)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameToken, 7L)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameLocation, -1L)

            val available = LiveStackProtocolCodec.decodeSnapshot(output, process, bindingMask = 1, task = task, expectedInvocation = InvocationId(8L))
            assertEquals(LiveBinding.Open0, available.binding)
            assertThrows<MalformedResult> {
                LiveStackProtocolCodec.decodeSnapshot(output, process, bindingMask = 2, task = task, expectedInvocation = InvocationId(8L))
            }
        }
    }

    @ParameterizedTest
    @EnumSource(LiveFailureReason::class)
    internal fun `refusedReadForFailure maps every LiveFailureReason without falling through`(reason: LiveFailureReason) {
        val mapped = LiveStackProtocolCodec.refusedReadForFailure(LiveFailure(LiveFailureStatus.InternalFailure, reason))
        assertFalse(mapped is LiveRead.Available)
    }

    @ParameterizedTest(name = "operation={0}")
    @EnumSource(LiveStackOperation::class)
    internal fun `legalOperationPair rejects negative and out-of-range status codes`(operation: LiveStackOperation) {
        assertTrue(LiveStackProtocolCodec.legalOperationPair(operation, STATUS_OK, REASON_NONE))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(operation, -1, 0))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(operation, 99, 0))
    }

    @Test
    fun `validateInfoPayload checks all fields and reserved slot`() {
        Arena.ofConfined().use { arena ->
            val info = arena.allocate(LiveStackLayouts.info)
            info.fill(0)
            info.set(JAVA_INT, LiveStackLayouts.versionOffset, 1)
            info.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.infoBytes)
            info.set(JAVA_LONG, LiveStackLayouts.infoCookie, process.cookie.value.toLong())
            info.set(JAVA_LONG, LiveStackLayouts.infoStartTicks, process.startTicks.value.toLong())
            info.set(JAVA_INT, LiveStackLayouts.infoPid, process.pid.value)
            info.set(JAVA_INT, LiveStackLayouts.infoArch, 1)
            info.set(JAVA_INT, LiveStackLayouts.infoWorkers, 256)
            info.set(JAVA_INT, LiveStackLayouts.infoClasses, 512)
            info.set(JAVA_INT, LiveStackLayouts.infoMethods, 4096)
            info.set(JAVA_INT, LiveStackLayouts.infoFrames, 128)
            info.set(JAVA_INT, LiveStackLayouts.infoBindings, 3)
            LiveStackProtocolCodec.validateInfoPayload(info, process, 3)
            info.set(JAVA_BYTE, info.byteSize() - 1L, 1)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.validateInfoPayload(info, process, 3) }
        }
    }

    private fun sampleTask(): TaskLease {
        val staging = InstallationOwner(UnsupportedNativeStackContexts, process, InstallationId(2L), WorkerCapacity(1))
        val target = String::class.java.methods.first { it.name == "length" }
        val enrolled = Enrollment(
            staging,
            CodeGeneration(3L),
            listOf(EnrolledClass(ClassToken(6L), String::class.java)),
            listOf(EnrolledMethod(MethodToken(7L), target, "length", "()I", target.modifiers)),
        )
        return TaskLease(WorkerOwner(staging.sealed(enrolled), WorkerId(4L), Tid(42)), TaskId(5L))
    }
}
