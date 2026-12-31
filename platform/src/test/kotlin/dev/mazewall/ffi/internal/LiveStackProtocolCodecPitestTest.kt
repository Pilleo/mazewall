package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.ClassToken
import dev.mazewall.platform.engine.CodeGeneration
import dev.mazewall.platform.engine.EnrolledClass
import dev.mazewall.platform.engine.EnrolledMethod
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationId
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.InvocationId
import dev.mazewall.platform.engine.LiveAbsentReason
import dev.mazewall.platform.engine.LiveArgumentMatch
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveFailure
import dev.mazewall.platform.engine.LiveFailureReason
import dev.mazewall.platform.engine.LiveFailureStatus
import dev.mazewall.platform.engine.LiveFrame
import dev.mazewall.platform.engine.LiveIncompleteReason
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.LivePendingReason
import dev.mazewall.platform.engine.LiveRead
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.LiveStaleReason
import dev.mazewall.platform.engine.LiveUnsupportedReason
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
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

class LiveStackProtocolCodecPitestTest {
    private val process = ProcessIdentity(Pid(41), ProcessCookie(0x1122334455667788uL), ProcessStartTicks(99uL))

    @Test
    fun `deploymentProcess accepts boundary pid values 1 and Int MAX_VALUE`() {
        val minPid = LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L, 1L))
        assertEquals(Pid(1), minPid.pid)
        assertEquals(ProcessCookie(1uL), minPid.cookie)
        assertEquals(ProcessStartTicks(2uL), minPid.startTicks)

        val maxPid = LiveStackProtocolCodec.deploymentProcess(longArrayOf(1L, 2L, Int.MAX_VALUE.toLong()))
        assertEquals(Pid(Int.MAX_VALUE), maxPid.pid)
    }

    @Test
    fun `header rejects bytes mismatch and returns exact reason`() {
        Arena.ofConfined().use { arena ->
            val segment = arena.allocate(LiveStackLayouts.receipt)
            segment.fill(0)
            segment.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
            segment.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.receiptBytes)
            segment.set(JAVA_INT, LiveStackLayouts.statusOffset, STATUS_BUSY)
            segment.set(JAVA_INT, LiveStackLayouts.reasonOffset, REASON_SLOT_CONTENDED)
            assertEquals(REASON_SLOT_CONTENDED, LiveStackProtocolCodec.header(segment, LiveStackLayouts.receiptBytes, STATUS_BUSY))

            segment.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.receiptBytes - 4)
            assertThrows<MalformedResult> {
                LiveStackProtocolCodec.header(segment, LiveStackLayouts.receiptBytes, STATUS_BUSY)
            }
        }
    }

    @Test
    fun `validateInfoPayload rejects every field mismatch and boundary mask`() {
        Arena.ofConfined().use { arena ->
            val info = validInfoSegment(arena, mask = 1)
            LiveStackProtocolCodec.validateInfoPayload(info, process, 1)

            val infoAll = validInfoSegment(arena, mask = ALL_BINDINGS)
            LiveStackProtocolCodec.validateInfoPayload(infoAll, process, ALL_BINDINGS)

            assertThrows<MalformedResult> { LiveStackProtocolCodec.validateInfoPayload(validInfoSegment(arena, ALL_BINDINGS), process, 0) }
            assertThrows<MalformedResult> { LiveStackProtocolCodec.validateInfoPayload(validInfoSegment(arena, ALL_BINDINGS), process, ALL_BINDINGS + 1) }

            val mutations = listOf<Pair<String, (MemorySegment) -> Unit>>(
                "cookie" to { it.set(JAVA_LONG, LiveStackLayouts.infoCookie, 999L) },
                "startTicks" to { it.set(JAVA_LONG, LiveStackLayouts.infoStartTicks, 999L) },
                "pid" to { it.set(JAVA_INT, LiveStackLayouts.infoPid, 999) },
                "arch" to { it.set(JAVA_INT, LiveStackLayouts.infoArch, LIVE_ARCH_X86_64 + 1) },
                "workers" to { it.set(JAVA_INT, LiveStackLayouts.infoWorkers, LIVE_MAX_WORKERS + 1) },
                "classes" to { it.set(JAVA_INT, LiveStackLayouts.infoClasses, LIVE_MAX_CLASSES + 1) },
                "methods" to { it.set(JAVA_INT, LiveStackLayouts.infoMethods, LIVE_MAX_METHODS + 1) },
                "frames" to { it.set(JAVA_INT, LiveStackLayouts.infoFrames, LIVE_MAX_FRAMES + 1) },
                "bindings" to { it.set(JAVA_INT, LiveStackLayouts.infoBindings, 1) },
                "reserved" to { it.set(JAVA_INT, LiveStackLayouts.infoReserved, 1) },
            )
            for ((name, mutate) in mutations) {
                val copy = validInfoSegment(arena, mask = ALL_BINDINGS)
                mutate(copy)
                assertThrows<MalformedResult>("expected MalformedResult for $name mismatch") {
                    LiveStackProtocolCodec.validateInfoPayload(copy, process, ALL_BINDINGS)
                }
            }
        }
    }

    @Test
    fun `validateEnrollmentTuple accepts valid tuple and rejects all duplicates, counts, and id collisions`() {
        val verified = LiveStackProtocolCodec.validateEnrollmentTuple(
            tuple = longArrayOf(10L, 2L, 2L, 20L, 21L, 30L, 31L),
            installationId = 2L,
            classCount = 2,
            methodCount = 2,
        )
        assertEquals(VerifiedEnrollmentTuple(10L, listOf(20L, 21L), listOf(30L, 31L)), verified)

        assertAll(
            // Wrong length
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 20L), 2L, 1, 1) } },
            // Class count mismatch
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 2L, 1L, 20L, 30L), 2L, 1, 1) } },
            // Method count mismatch
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 2L, 20L, 30L), 2L, 1, 1) } },
            // Zero semanticId in tokens
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 0L, 30L), 2L, 1, 1) } },
            // Out-of-range semanticId
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, LIVE_MAX_ID + 1L, 30L), 2L, 1, 1) } },
            // Generation == installationId
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(2L, 1L, 1L, 20L, 30L), 2L, 1, 1) } },
            // Class token == installationId
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 2L, 30L), 2L, 1, 1) } },
            // Method token == installationId
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 20L, 2L), 2L, 1, 1) } },
            // Duplicate class tokens
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 2L, 1L, 20L, 20L, 30L), 2L, 2, 1) } },
            // Duplicate method tokens
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 2L, 20L, 30L, 30L), 2L, 1, 2) } },
            // Class token == method token
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 20L, 20L), 2L, 1, 1) } },
            // Token == generation
            { assertThrows<MalformedResult> { LiveStackProtocolCodec.validateEnrollmentTuple(longArrayOf(10L, 1L, 1L, 10L, 30L), 2L, 1, 1) } },
        )
    }

    @Test
    fun `zeroPayload verifies every byte from payloadOffset to end`() {
        Arena.ofConfined().use { arena ->
            val segment = arena.allocate(LiveStackLayouts.receipt)
            segment.fill(0)
            // Non-zero bytes inside header are ignored.
            segment.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
            LiveStackProtocolCodec.zeroPayload(segment)

            segment.set(JAVA_BYTE, LiveStackLayouts.payloadOffset, 1)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.zeroPayload(segment) }

            segment.set(JAVA_BYTE, LiveStackLayouts.payloadOffset, 0)
            segment.set(JAVA_BYTE, segment.byteSize() - 1L, 1)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.zeroPayload(segment) }
        }
    }

    @Test
    fun `semanticId checks inclusive bounds 1 to LIVE_MAX_ID`() {
        assertFalse(LiveStackProtocolCodec.semanticId(0L))
        assertFalse(LiveStackProtocolCodec.semanticId(-1L))
        assertTrue(LiveStackProtocolCodec.semanticId(1L))
        assertTrue(LiveStackProtocolCodec.semanticId(LIVE_MAX_ID))
        assertFalse(LiveStackProtocolCodec.semanticId(LIVE_MAX_ID + 1L))
    }

    @Test
    fun `legalInfoPair and legalOperationPair enforce exact status-reason matrix`() {
        assertTrue(LiveStackProtocolCodec.legalInfoPair(STATUS_OK, REASON_NONE))
        assertTrue(LiveStackProtocolCodec.legalInfoPair(STATUS_UNSUPPORTED, REASON_MISSING_BINDING))
        assertTrue(LiveStackProtocolCodec.legalInfoPair(STATUS_STALE, REASON_SHUTDOWN))
        assertTrue(LiveStackProtocolCodec.legalInfoPair(STATUS_EXHAUSTED, REASON_ID_EXHAUSTED))
        assertFalse(LiveStackProtocolCodec.legalInfoPair(STATUS_BUSY, REASON_SLOT_CONTENDED))
        assertFalse(LiveStackProtocolCodec.legalInfoPair(STATUS_ABSENT, REASON_NO_TASK))

        // Operation-specific pairs
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Copy, STATUS_ABSENT, REASON_NO_TASK))
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Copy, STATUS_INCOMPLETE, REASON_OVERFLOW))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Reserve, STATUS_ABSENT, REASON_NO_TASK))
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Reserve, STATUS_EXHAUSTED, REASON_CAPACITY))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.End, STATUS_EXHAUSTED, REASON_CAPACITY))
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.RetireWorker, STATUS_BUSY, REASON_NOT_PHYSICALLY_RETIRED))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.RetireWorker, STATUS_BUSY, REASON_CLEANUP_PENDING))
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.RetireInstallation, STATUS_BUSY, REASON_CLEANUP_PENDING))
        assertFalse(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Invalidate, STATUS_BUSY, REASON_SLOT_CONTENDED))
        assertTrue(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Invalidate, STATUS_STALE, REASON_IDENTITY_MISMATCH))
    }

    @Test
    fun `failure maps all legal statuses and reasons and rejects unknowns`() {
        assertEquals(LiveFailure(LiveFailureStatus.Busy, LiveFailureReason.SlotContended), LiveStackProtocolCodec.failure(STATUS_BUSY, REASON_SLOT_CONTENDED))
        assertEquals(LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.Shutdown), LiveStackProtocolCodec.failure(STATUS_STALE, REASON_SHUTDOWN))
        assertEquals(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.AbiMismatch), LiveStackProtocolCodec.failure(STATUS_UNSUPPORTED, REASON_ABI_MISMATCH))
        assertEquals(LiveFailure(LiveFailureStatus.InvalidArgument, LiveFailureReason.Malformed), LiveStackProtocolCodec.failure(STATUS_INVALID_ARGUMENT, REASON_MALFORMED))
        assertEquals(LiveFailure(LiveFailureStatus.Exhausted, LiveFailureReason.Capacity), LiveStackProtocolCodec.failure(STATUS_EXHAUSTED, REASON_CAPACITY))
        assertEquals(LiveFailure(LiveFailureStatus.InternalFailure, LiveFailureReason.NativeFailure), LiveStackProtocolCodec.failure(STATUS_INTERNAL_FAILURE, REASON_NATIVE_FAILURE))

        assertThrows<MalformedResult> { LiveStackProtocolCodec.failure(STATUS_OK, REASON_NONE) }
        assertThrows<MalformedResult> { LiveStackProtocolCodec.failure(STATUS_BUSY, -1) }
    }

    @Test
    fun `readFailure maps every status and reason and rejects unknown codes`() {
        assertEquals(LiveRead.Absent(LiveAbsentReason.NoTask), LiveStackProtocolCodec.readFailure(STATUS_ABSENT, REASON_NO_TASK))
        assertEquals(LiveRead.Absent(LiveAbsentReason.NoActiveInvocation), LiveStackProtocolCodec.readFailure(STATUS_ABSENT, REASON_NO_ACTIVE_INVOCATION))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.CaptureFailed), LiveStackProtocolCodec.readFailure(STATUS_INCOMPLETE, REASON_CAPTURE_FAILED))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.Overflow), LiveStackProtocolCodec.readFailure(STATUS_INCOMPLETE, REASON_OVERFLOW))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.UnknownMethod), LiveStackProtocolCodec.readFailure(STATUS_INCOMPLETE, REASON_UNKNOWN_METHOD))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.NestedOrCallback), LiveStackProtocolCodec.readFailure(STATUS_INCOMPLETE, REASON_NESTED_OR_CALLBACK))
        assertEquals(LiveRead.Busy, LiveStackProtocolCodec.readFailure(STATUS_BUSY, REASON_SLOT_CONTENDED))
        assertEquals(LiveRead.Stale(LiveStaleReason.IdentityMismatch), LiveStackProtocolCodec.readFailure(STATUS_STALE, REASON_IDENTITY_MISMATCH))
        assertEquals(LiveRead.Stale(LiveStaleReason.GenerationInvalid), LiveStackProtocolCodec.readFailure(STATUS_STALE, REASON_GENERATION_INVALID))
        assertEquals(LiveRead.Stale(LiveStaleReason.Shutdown), LiveStackProtocolCodec.readFailure(STATUS_STALE, REASON_SHUTDOWN))
        assertEquals(LiveRead.Stale(LiveStaleReason.InstallationRevoked), LiveStackProtocolCodec.readFailure(STATUS_STALE, REASON_INSTALLATION_REVOKED))
        assertEquals(LiveRead.Unsupported(LiveUnsupportedReason.MissingBinding), LiveStackProtocolCodec.readFailure(STATUS_UNSUPPORTED, REASON_MISSING_BINDING))
        assertEquals(LiveRead.Unsupported(LiveUnsupportedReason.RuntimeMismatch), LiveStackProtocolCodec.readFailure(STATUS_UNSUPPORTED, REASON_RUNTIME_MISMATCH))
        assertEquals(LiveRead.Unsupported(LiveUnsupportedReason.AbiMismatch), LiveStackProtocolCodec.readFailure(STATUS_UNSUPPORTED, REASON_ABI_MISMATCH))
        assertEquals(LiveRead.Unsupported(LiveUnsupportedReason.RetransformUnavailable), LiveStackProtocolCodec.readFailure(STATUS_UNSUPPORTED, REASON_RETRANSFORM_UNAVAILABLE))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.InvalidArgument), LiveStackProtocolCodec.readFailure(STATUS_INVALID_ARGUMENT, REASON_MALFORMED))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.IdExhausted), LiveStackProtocolCodec.readFailure(STATUS_EXHAUSTED, REASON_ID_EXHAUSTED))
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.NativeFailure), LiveStackProtocolCodec.readFailure(STATUS_INTERNAL_FAILURE, REASON_NATIVE_FAILURE))

        assertThrows<MalformedResult> { LiveStackProtocolCodec.readFailure(STATUS_INCOMPLETE, -1) }
        assertThrows<MalformedResult> { LiveStackProtocolCodec.readFailure(STATUS_STALE, -1) }
        assertThrows<MalformedResult> { LiveStackProtocolCodec.readFailure(STATUS_UNSUPPORTED, -1) }
        assertThrows<MalformedResult> { LiveStackProtocolCodec.readFailure(99, 0) }
    }

    @Test
    fun `pendingReasonForBusyFailure maps the three busy reasons and rejects all others`() {
        val allowed = mapOf(
            LiveFailureReason.SlotContended to LivePendingReason.SlotContended,
            LiveFailureReason.NotPhysicallyRetired to LivePendingReason.NotPhysicallyRetired,
            LiveFailureReason.CleanupPending to LivePendingReason.CleanupPending,
        )
        for (reason in LiveFailureReason.entries) {
            val expected = allowed[reason]
            if (expected != null) {
                assertEquals(expected, LiveStackProtocolCodec.pendingReasonForBusyFailure(reason))
            } else {
                assertThrows<MalformedResult>("expected MalformedResult for $reason") {
                    LiveStackProtocolCodec.pendingReasonForBusyFailure(reason)
                }
            }
        }
    }

    @Test
    fun `refusedReadForFailure asserts exact mapping for every LiveFailureReason`() {
        val expected = mapOf(
            LiveFailureReason.MissingBinding to LiveRead.Unsupported(LiveUnsupportedReason.MissingBinding),
            LiveFailureReason.RuntimeMismatch to LiveRead.Unsupported(LiveUnsupportedReason.RuntimeMismatch),
            LiveFailureReason.AbiMismatch to LiveRead.Unsupported(LiveUnsupportedReason.AbiMismatch),
            LiveFailureReason.RetransformUnavailable to LiveRead.Unsupported(LiveUnsupportedReason.RetransformUnavailable),
            LiveFailureReason.AdapterNotImplemented to LiveRead.Unsupported(LiveUnsupportedReason.AdapterNotImplemented),
            LiveFailureReason.IdentityMismatch to LiveRead.Stale(LiveStaleReason.IdentityMismatch),
            LiveFailureReason.GenerationInvalid to LiveRead.Stale(LiveStaleReason.GenerationInvalid),
            LiveFailureReason.Shutdown to LiveRead.Stale(LiveStaleReason.Shutdown),
            LiveFailureReason.InstallationRevoked to LiveRead.Stale(LiveStaleReason.InstallationRevoked),
            LiveFailureReason.SlotContended to LiveRead.Busy,
            LiveFailureReason.Malformed to LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult),
            LiveFailureReason.IdExhausted to LiveRead.Incomplete(LiveIncompleteReason.IdExhausted),
            LiveFailureReason.Capacity to LiveRead.Incomplete(LiveIncompleteReason.NativeFailure),
            LiveFailureReason.RegistrationMissing to LiveRead.Incomplete(LiveIncompleteReason.NativeFailure),
            LiveFailureReason.NativeFailure to LiveRead.Incomplete(LiveIncompleteReason.NativeFailure),
            LiveFailureReason.NotPhysicallyRetired to LiveRead.Incomplete(LiveIncompleteReason.NativeFailure),
            LiveFailureReason.CleanupPending to LiveRead.Incomplete(LiveIncompleteReason.NativeFailure),
        )
        for (reason in LiveFailureReason.entries) {
            assertEquals(expected.getValue(reason), LiveStackProtocolCodec.refusedReadForFailure(LiveFailure(LiveFailureStatus.InternalFailure, reason)))
        }
    }

    @Test
    fun `decodeMatchStatus rejects unknown raw status`() {
        Arena.ofConfined().use { arena ->
            val out = arena.allocate(LiveStackLayouts.matchResult)
            out.fill(0)
            out.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
            out.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.matchResultBytes)
            out.set(JAVA_INT, LiveStackLayouts.statusOffset, 9)
            assertThrows<MalformedResult> { LiveStackProtocolCodec.decodeMatchStatus(out, 9) }

            out.set(JAVA_INT, LiveStackLayouts.statusOffset, MATCH_STATUS_MATCH)
            assertEquals(LiveArgumentMatch.Match, LiveStackProtocolCodec.decodeMatchStatus(out, MATCH_STATUS_MATCH))
        }
    }

    @Test
    fun `request encodes exact header and fields for every LiveStackCommand`() {
        val fixture = sampleFixture()
        val commands = listOf(
            LiveStackCommand.Reserve(WorkerCapacity(2)) to Triple(0L, 0L, 0L),
            LiveStackCommand.Seal(fixture.staging, CodeGeneration(3L)) to Triple(2L, 0L, 0L),
            LiveStackCommand.Register(fixture.sealedOwner, CodeGeneration(3L), Tid(42)) to Triple(2L, 0L, 0L),
            LiveStackCommand.Begin(fixture.worker) to Triple(2L, 4L, 0L),
            LiveStackCommand.End(fixture.task) to Triple(2L, 4L, 5L),
            LiveStackCommand.Invalidate(fixture.sealedOwner) to Triple(2L, 0L, 0L),
            LiveStackCommand.RetireWorker(fixture.worker) to Triple(2L, 4L, 0L),
            LiveStackCommand.RetireInstallation(fixture.sealedOwner) to Triple(2L, 0L, 0L),
            LiveStackCommand.Copy(fixture.task, InvocationId(8L)) to Triple(2L, 4L, 5L),
            LiveStackCommand.Copy(fixture.task, null) to Triple(2L, 4L, 5L),
        )
        Arena.ofConfined().use { arena ->
            for ((command, ids) in commands) {
                val seg = LiveStackProtocolCodec.request(process, arena, command)
                assertEquals(LIVE_ABI_VERSION, seg.get(JAVA_INT, LiveStackLayouts.requestVersion))
                assertEquals(LiveStackLayouts.requestBytes, seg.get(JAVA_INT, LiveStackLayouts.requestSize))
                assertEquals(command.operation.wire, seg.get(JAVA_INT, LiveStackLayouts.requestOperation))
                assertEquals(process.cookie.value.toLong(), seg.get(JAVA_LONG, LiveStackLayouts.requestCookie))
                assertEquals(process.startTicks.value.toLong(), seg.get(JAVA_LONG, LiveStackLayouts.requestStartTicks))
                assertEquals(ids.first, seg.get(JAVA_LONG, LiveStackLayouts.requestInstallation))
                assertEquals(ids.second, seg.get(JAVA_LONG, LiveStackLayouts.requestWorker))
                assertEquals(ids.third, seg.get(JAVA_LONG, LiveStackLayouts.requestTask))
                assertEquals(process.pid.value, seg.get(JAVA_INT, LiveStackLayouts.requestPid))
                val expectedInv = if (command is LiveStackCommand.Copy) command.invocation?.value ?: 0L else 0L
                assertEquals(expectedInv, seg.get(JAVA_LONG, LiveStackLayouts.requestInvocation))
                val expectedCap = if (command is LiveStackCommand.Reserve) command.capacity.value else 0
                assertEquals(expectedCap, seg.get(JAVA_INT, LiveStackLayouts.requestCapacity))
            }
        }
    }

    @Test
    fun `matchRequest encodes all argument fields`() {
        val fixture = sampleFixture()
        val snapshot = LiveSnapshot(fixture.task, InvocationId(8L), PublicationId(9L), LiveBinding.Openat0, listOf(LiveFrame(MethodToken(7L), -1L)))
        Arena.ofConfined().use { arena ->
            val seg = LiveStackProtocolCodec.matchRequest(
                process,
                arena,
                fixture.task,
                snapshot,
                LiveMatchArguments.Openat0(-100, 0x1234L, 0x80000, 0x1ff),
            )
            assertEquals(-100, seg.get(JAVA_INT, LiveStackLayouts.matchRequestDirfdBits))
            assertEquals(0x1234L, seg.get(JAVA_LONG, LiveStackLayouts.matchRequestPathBits))
            assertEquals(0x80000, seg.get(JAVA_INT, LiveStackLayouts.matchRequestFlagsBits))
            assertEquals(0x1ff, seg.get(JAVA_INT, LiveStackLayouts.matchRequestModeBits))
            assertEquals(OPENAT0_BINDING, seg.get(JAVA_INT, LiveStackLayouts.matchRequestKind))
            assertEquals(9L, seg.get(JAVA_LONG, LiveStackLayouts.matchRequestExpectedPublication))
            assertEquals(0L, seg.get(JAVA_LONG, LiveStackLayouts.matchRequestReserved))
        }
    }

    @Test
    fun `decodeReceipt accepts all lifecycle commands and rejects mismatches`() {
        val fixture = sampleFixture()
        val cases = listOf(
            Triple(LiveStackCommand.Reserve(WorkerCapacity(2)), LiveReceipt(99L, 0L, 0L), 0L to 0) to 2,
            Triple(LiveStackCommand.Seal(fixture.staging, CodeGeneration(3L)), LiveReceipt(2L, 0L, 0L), 3L to 0) to 2,
            Triple(LiveStackCommand.Register(fixture.sealedOwner, CodeGeneration(3L), Tid(42)), LiveReceipt(2L, 50L, 0L), 3L to 42) to 2,
            Triple(LiveStackCommand.Begin(fixture.worker), LiveReceipt(2L, 4L, 51L), 3L to 42) to 0,
            Triple(LiveStackCommand.End(fixture.task), LiveReceipt(2L, 4L, 5L), 3L to 42) to 0,
            Triple(LiveStackCommand.Invalidate(fixture.sealedOwner), LiveReceipt(2L, 0L, 0L), 0L to 0) to 0,
            Triple(LiveStackCommand.RetireWorker(fixture.worker), LiveReceipt(2L, 4L, 0L), 3L to 42) to 2,
            Triple(LiveStackCommand.RetireInstallation(fixture.sealedOwner), LiveReceipt(2L, 0L, 0L), 0L to 0) to 0,
        )
        Arena.ofConfined().use { arena ->
            for ((spec, capacity) in cases) {
                val (command, expected, genTid) = spec
                val out = validReceiptSegment(arena, expected, genTid.first, genTid.second, capacity)
                assertEquals(expected, LiveStackProtocolCodec.decodeReceipt(out, process, command))
            }

            // Fresh ID collision for Register (worker == installation/generation/class/method)
            val badRegister = validReceiptSegment(arena, LiveReceipt(2L, 6L, 0L), 3L, 42, 2)
            assertThrows<MalformedResult> {
                LiveStackProtocolCodec.decodeReceipt(badRegister, process, LiveStackCommand.Register(fixture.sealedOwner, CodeGeneration(3L), Tid(42)))
            }

            // Fresh ID collision for Begin (task == worker)
            val badBegin = validReceiptSegment(arena, LiveReceipt(2L, 4L, 4L), 3L, 42, 0)
            assertThrows<MalformedResult> {
                LiveStackProtocolCodec.decodeReceipt(badBegin, process, LiveStackCommand.Begin(fixture.worker))
            }

            // Receipt field mismatches
            val sealCmd = LiveStackCommand.Seal(fixture.staging, CodeGeneration(3L))
            val sealExpected = LiveReceipt(2L, 0L, 0L)
            val mismatches = listOf<Pair<String, (MemorySegment) -> Unit>>(
                "cookie" to { it.set(JAVA_LONG, LiveStackLayouts.receiptCookie, 1L) },
                "startTicks" to { it.set(JAVA_LONG, LiveStackLayouts.receiptStartTicks, 1L) },
                "pid" to { it.set(JAVA_INT, LiveStackLayouts.receiptPid, 1) },
                "installation" to { it.set(JAVA_LONG, LiveStackLayouts.receiptInstallation, 9L) },
                "worker" to { it.set(JAVA_LONG, LiveStackLayouts.receiptWorker, 9L) },
                "task" to { it.set(JAVA_LONG, LiveStackLayouts.receiptTask, 9L) },
                "generation" to { it.set(JAVA_LONG, LiveStackLayouts.receiptGeneration, 9L) },
                "invocation" to { it.set(JAVA_LONG, LiveStackLayouts.receiptInvocation, 1L) },
                "tid" to { it.set(JAVA_INT, LiveStackLayouts.receiptTid, 99) },
                "capacity" to { it.set(JAVA_INT, LiveStackLayouts.receiptCapacity, 9) },
                "slots" to { it.set(JAVA_INT, LiveStackLayouts.receiptSlots, 9) },
            )
            for ((name, mutate) in mismatches) {
                val seg = validReceiptSegment(arena, sealExpected, 3L, 0, 2)
                mutate(seg)
                assertThrows<MalformedResult>("expected MalformedResult for receipt $name mismatch") {
                    LiveStackProtocolCodec.decodeReceipt(seg, process, sealCmd)
                }
            }
        }
    }

    @Test
    fun `decodeSnapshot validates identity, ids, bindings, frames, and trailing zeros`() {
        val fixture = sampleFixture()
        Arena.ofConfined().use { arena ->
            val openat = validSnapshotSegment(arena, fixture.task, binding = OPENAT0_BINDING)
            val decoded = LiveStackProtocolCodec.decodeSnapshot(openat, process, ALL_BINDINGS, fixture.task, expectedInvocation = null)
            assertEquals(LiveBinding.Openat0, decoded.binding)
            assertEquals(InvocationId(8L), decoded.invocation)
            assertEquals(PublicationId(9L), decoded.publication)
            assertEquals(listOf(LiveFrame(MethodToken(7L), 12L)), decoded.frames)

            val mismatches = listOf<Pair<String, (MemorySegment) -> Unit>>(
                "cookie" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotCookie, 1L) },
                "startTicks" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotStartTicks, 1L) },
                "installation" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotInstallation, 99L) },
                "worker" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotWorker, 99L) },
                "task" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotTask, 99L) },
                "generation" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotGeneration, 99L) },
                "pid" to { it.set(JAVA_INT, LiveStackLayouts.snapshotPid, 99) },
                "tid" to { it.set(JAVA_INT, LiveStackLayouts.snapshotTid, 99) },
                "invocationZero" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotInvocation, 0L) },
                "publicationZero" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotPublication, 0L) },
                "parentNonZero" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotParent, 1L) },
                "invocationCollides" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotInvocation, 2L) },
                "publicationCollides" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotPublication, 5L) },
                "publicationEqualsInvocation" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotPublication, 8L) },
                "bindingZero" to { it.set(JAVA_INT, LiveStackLayouts.snapshotBinding, 0) },
                "bindingSix" to { it.set(JAVA_INT, LiveStackLayouts.snapshotBinding, 6) },
                "countZero" to { it.set(JAVA_INT, LiveStackLayouts.snapshotCount, 0) },
                "countTooHigh" to { it.set(JAVA_INT, LiveStackLayouts.snapshotCount, LIVE_MAX_FRAMES + 1) },
                "frameTokenUnknown" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameToken, 999L) },
                "frameTokenZero" to { it.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameToken, 0L) },
                "trailingNonZero" to { it.set(JAVA_BYTE, LiveStackLayouts.snapshotBytes.toLong() - 1L, 1) },
            )
            for ((name, mutate) in mismatches) {
                val seg = validSnapshotSegment(arena, fixture.task, binding = OPEN0_BINDING)
                mutate(seg)
                assertThrows<MalformedResult>("expected MalformedResult for snapshot $name mismatch") {
                    LiveStackProtocolCodec.decodeSnapshot(seg, process, ALL_BINDINGS, fixture.task, InvocationId(8L))
                }
            }

            // Expected invocation mismatch
            assertThrows<MalformedResult> {
                LiveStackProtocolCodec.decodeSnapshot(openat, process, ALL_BINDINGS, fixture.task, InvocationId(99L))
            }
        }
    }

    private fun validInfoSegment(
        arena: Arena,
        mask: Int,
    ): MemorySegment =
        arena.allocate(LiveStackLayouts.info).also { info ->
            info.fill(0)
            info.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
            info.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.infoBytes)
            info.set(JAVA_LONG, LiveStackLayouts.infoCookie, process.cookie.value.toLong())
            info.set(JAVA_LONG, LiveStackLayouts.infoStartTicks, process.startTicks.value.toLong())
            info.set(JAVA_INT, LiveStackLayouts.infoPid, process.pid.value)
            info.set(JAVA_INT, LiveStackLayouts.infoArch, LIVE_ARCH_X86_64)
            info.set(JAVA_INT, LiveStackLayouts.infoWorkers, LIVE_MAX_WORKERS)
            info.set(JAVA_INT, LiveStackLayouts.infoClasses, LIVE_MAX_CLASSES)
            info.set(JAVA_INT, LiveStackLayouts.infoMethods, LIVE_MAX_METHODS)
            info.set(JAVA_INT, LiveStackLayouts.infoFrames, LIVE_MAX_FRAMES)
            info.set(JAVA_INT, LiveStackLayouts.infoBindings, mask)
            info.set(JAVA_INT, LiveStackLayouts.infoReserved, 0)
        }

    private fun validReceiptSegment(
        arena: Arena,
        receipt: LiveReceipt,
        generation: Long,
        tid: Int,
        capacity: Int,
    ): MemorySegment =
        arena.allocate(LiveStackLayouts.receipt).also { out ->
            out.fill(0)
            out.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
            out.set(JAVA_INT, LiveStackLayouts.bytesOffset, LiveStackLayouts.receiptBytes)
            out.set(JAVA_LONG, LiveStackLayouts.receiptCookie, process.cookie.value.toLong())
            out.set(JAVA_LONG, LiveStackLayouts.receiptStartTicks, process.startTicks.value.toLong())
            out.set(JAVA_INT, LiveStackLayouts.receiptPid, process.pid.value)
            out.set(JAVA_LONG, LiveStackLayouts.receiptInstallation, receipt.installation)
            out.set(JAVA_LONG, LiveStackLayouts.receiptWorker, receipt.worker)
            out.set(JAVA_LONG, LiveStackLayouts.receiptTask, receipt.task)
            out.set(JAVA_LONG, LiveStackLayouts.receiptGeneration, generation)
            out.set(JAVA_LONG, LiveStackLayouts.receiptInvocation, 0L)
            out.set(JAVA_INT, LiveStackLayouts.receiptTid, tid)
            out.set(JAVA_INT, LiveStackLayouts.receiptCapacity, capacity)
            out.set(JAVA_INT, LiveStackLayouts.receiptSlots, capacity)
        }

    private fun validSnapshotSegment(
        arena: Arena,
        task: TaskLease,
        binding: Int,
    ): MemorySegment =
        arena.allocate(LiveStackLayouts.snapshot).also { output ->
            output.fill(0)
            output.set(JAVA_INT, LiveStackLayouts.versionOffset, LIVE_ABI_VERSION)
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
            output.set(JAVA_INT, LiveStackLayouts.snapshotBinding, binding)
            output.set(JAVA_INT, LiveStackLayouts.snapshotCount, 1)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameToken, 7L)
            output.set(JAVA_LONG, LiveStackLayouts.snapshotFrames + LiveStackLayouts.frameLocation, 12L)
        }

    private data class Fixture(
        val staging: InstallationOwner,
        val sealedOwner: InstallationOwner,
        val worker: WorkerOwner,
        val task: TaskLease,
    )

    private fun sampleFixture(): Fixture {
        val staging = InstallationOwner(UnsupportedNativeStackContexts, process, InstallationId(2L), WorkerCapacity(2))
        val target = String::class.java.methods.first { it.name == "length" }
        val enrolled = Enrollment(
            staging,
            CodeGeneration(3L),
            listOf(EnrolledClass(ClassToken(6L), String::class.java)),
            listOf(EnrolledMethod(MethodToken(7L), target, "length", "()I", target.modifiers)),
        )
        val sealedOwner = staging.sealed(enrolled)
        val worker = WorkerOwner(sealedOwner, WorkerId(4L), Tid(42))
        val task = TaskLease(worker, TaskId(5L))
        return Fixture(staging, sealedOwner, worker, task)
    }
}
