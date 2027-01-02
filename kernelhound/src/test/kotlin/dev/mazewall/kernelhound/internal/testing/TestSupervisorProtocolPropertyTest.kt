@file:OptIn(io.kotest.common.ExperimentalKotest::class)

package dev.mazewall.kernelhound.internal.testing

import io.kotest.property.Arb
import io.kotest.property.PropTestConfig
import io.kotest.property.arbitrary.arbitrary
import io.kotest.property.arbitrary.boolean
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.choice
import io.kotest.property.arbitrary.constant
import io.kotest.property.arbitrary.enum
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.long
import io.kotest.property.arbitrary.map
import io.kotest.property.checkAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * Deterministic `kotest-property` round-trip, chunk-boundary, truncation, and fuzz tests
 * over [TestSupervisorProtocol].
 */
class TestSupervisorProtocolPropertyTest {
    private val config = PropTestConfig(iterations = 150, seed = 0x5A17_C0DEL)

    private val helloArb: Arb<TestSupervisorHello> =
        arbitrary {
            TestSupervisorHello(
                inspectorTid = Arb.int().bind(),
                samplerTid = Arb.int().bind(),
                jimageFd = Arb.int(-1..65_535).bind(),
            )
        }

    private val commandArb: Arb<SupervisorCommand> =
        Arb.choice(
            arbitrary {
                SupervisorCommand.SetMode(
                    ruleMask = Arb.int().bind(),
                    forwardFutex = Arb.boolean().bind(),
                    resetFutexCounts = Arb.boolean().bind(),
                )
            },
            arbitrary {
                SupervisorCommand.RegisterBypassTid(
                    tid = Arb.int().bind(),
                    enabled = Arb.boolean().bind(),
                )
            },
            arbitrary {
                SupervisorCommand.ValidateAndCommit(
                    notifId = Arb.long().bind(),
                    decision = Arb.enum<CommitDecision>().bind(),
                    timeoutMs = Arb.int().bind(),
                )
            },
            arbitrary {
                val ids = Arb.list(Arb.long(), 0..16).bind().toLongArray()
                SupervisorCommand.ReleaseNotifs(ids)
            },
            arbitrary {
                SupervisorCommand.QueryFutex(
                    requestId = Arb.long().bind(),
                    tids = Arb.list(Arb.int(), 0..16).bind(),
                )
            },
            Arb.constant(SupervisorCommand.EnterPassThrough),
            Arb.constant(SupervisorCommand.RevokeJimageFd),
        )

    private val eventArb: Arb<SupervisorEvent> =
        Arb.choice(
            arbitrary {
                val args =
                    LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT) {
                        Arb.long().bind()
                    }
                SupervisorEvent.Notification(
                    notifId = Arb.long().bind(),
                    pid = Arb.int().bind(),
                    nr = Arb.int().bind(),
                    args = args,
                )
            },
            Arb.long().map(SupervisorEvent::CommitOk),
            Arb.long().map(SupervisorEvent::CommitStale),
            arbitrary {
                SupervisorEvent.InspectionExpired(
                    notifId = Arb.long().bind(),
                    pid = Arb.int().bind(),
                    nr = Arb.int().bind(),
                )
            },
            arbitrary {
                val size = Arb.int(0..12).bind()
                val counts = LinkedHashMap<Int, Long>(size)
                repeat(size) {
                    counts[Arb.int().bind()] = Arb.long().bind()
                }
                SupervisorEvent.FutexCounts(
                    requestId = Arb.long().bind(),
                    counts = counts,
                )
            },
        )

    @Test
    fun `HELLO frame round-trips and rejects truncated or corrupted headers`(): Unit =
        runBlocking {
            checkAll(config, helloArb) { hello ->
                val encoded = TestSupervisorProtocol.encodeHello(hello)
                val decoded = TestSupervisorProtocol.decodeHello(encoded)
                assertEquals(hello.inspectorTid, decoded.inspectorTid)
                assertEquals(hello.samplerTid, decoded.samplerTid)
                assertEquals(hello.jimageFd, decoded.jimageFd)

                if (encoded.isNotEmpty()) {
                    val truncated = encoded.copyOf(encoded.size - 1)
                    assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeHello(truncated) }
                }
            }
        }

    @Test
    fun `all SupervisorCommand variants round-trip and reject truncated payloads`(): Unit =
        runBlocking {
            checkAll(config, commandArb) { command ->
                val frameBytes = TestSupervisorProtocol.encodeCommand(command)
                val decoder = TestSupervisorProtocol.FrameStreamDecoder()
                decoder.append(frameBytes, frameBytes.size)
                val frame = checkNotNull(decoder.nextFrame())
                assertNull(decoder.nextFrame())
                val decoded = TestSupervisorProtocol.decodeCommand(frame.type, frame.payload)
                assertCommandEquals(command, decoded)

                if (frame.payload.isNotEmpty()) {
                    val truncated = frame.payload.copyOf(frame.payload.size - 1)
                    assertThrows<IllegalArgumentException> {
                        TestSupervisorProtocol.decodeCommand(frame.type, truncated)
                    }
                }
            }
        }

    @Test
    fun `all SupervisorEvent variants round-trip across arbitrary chunk boundaries`(): Unit =
        runBlocking {
            checkAll(config, Arb.list(eventArb, 1..8), Arb.int(1..17)) { events, chunkSize ->
                val stream =
                    events
                        .map(TestSupervisorProtocol::encodeEvent)
                        .fold(ByteArray(0)) { acc, next -> acc + next }
                val decoder = TestSupervisorProtocol.FrameStreamDecoder()
                val decoded = ArrayList<SupervisorEvent>()
                var offset = 0
                while (offset < stream.size) {
                    val end = minOf(stream.size, offset + chunkSize)
                    decoder.append(stream.copyOfRange(offset, end), end - offset)
                    while (true) {
                        val frame = decoder.nextFrame() ?: break
                        decoded += TestSupervisorProtocol.decodeEvent(frame.type, frame.payload)
                    }
                    offset = end
                }
                assertEquals(events.size, decoded.size)
                events.zip(decoded).forEach { (expected, actual) -> assertEventEquals(expected, actual) }
            }
        }

    @Test
    fun `fuzzing FrameStreamDecoder and decodeCommand or decodeEvent only yields null or IllegalArgumentException`(): Unit =
        runBlocking {
            checkAll(
                config,
                Arb.byte(),
                Arb.byteArray(Arb.int(0..96), Arb.byte()),
            ) { type, payload ->
                try {
                    val cmd = TestSupervisorProtocol.decodeCommand(type, payload)
                    assertNotNull(cmd)
                } catch (_: IllegalArgumentException) {
                    // Expected rejection of malformed command frame.
                }

                try {
                    val evt = TestSupervisorProtocol.decodeEvent(type, payload)
                    assertNotNull(evt)
                } catch (_: IllegalArgumentException) {
                    // Expected rejection of malformed event frame.
                }

                val decoder = TestSupervisorProtocol.FrameStreamDecoder()
                decoder.append(payload, payload.size)
                try {
                    val frame = decoder.nextFrame()
                    if (frame != null) {
                        assertTrue(frame.payload.size <= TestSupervisorProtocol.MAX_FRAME_PAYLOAD_BYTES)
                    }
                } catch (_: IllegalArgumentException) {
                    // Expected rejection of invalid frame payload length.
                }
            }
        }

    private fun assertCommandEquals(
        expected: SupervisorCommand,
        actual: SupervisorCommand,
    ) {
        when (expected) {
            is SupervisorCommand.SetMode -> {
                assertTrue(actual is SupervisorCommand.SetMode)
                actual as SupervisorCommand.SetMode
                assertEquals(expected.ruleMask, actual.ruleMask)
                assertEquals(expected.forwardFutex, actual.forwardFutex)
                assertEquals(expected.resetFutexCounts, actual.resetFutexCounts)
            }
            is SupervisorCommand.RegisterBypassTid -> {
                assertTrue(actual is SupervisorCommand.RegisterBypassTid)
                actual as SupervisorCommand.RegisterBypassTid
                assertEquals(expected.tid, actual.tid)
                assertEquals(expected.enabled, actual.enabled)
            }
            is SupervisorCommand.ValidateAndCommit -> {
                assertTrue(actual is SupervisorCommand.ValidateAndCommit)
                actual as SupervisorCommand.ValidateAndCommit
                assertEquals(expected.notifId, actual.notifId)
                assertEquals(expected.decision, actual.decision)
                assertEquals(expected.timeoutMs, actual.timeoutMs)
            }
            is SupervisorCommand.ReleaseNotifs -> {
                assertTrue(actual is SupervisorCommand.ReleaseNotifs)
                actual as SupervisorCommand.ReleaseNotifs
                assertArrayEquals(expected.notifIds, actual.notifIds)
            }
            is SupervisorCommand.QueryFutex -> {
                assertTrue(actual is SupervisorCommand.QueryFutex)
                actual as SupervisorCommand.QueryFutex
                assertEquals(expected.requestId, actual.requestId)
                assertEquals(expected.tids, actual.tids)
            }
            SupervisorCommand.EnterPassThrough -> assertEquals(SupervisorCommand.EnterPassThrough, actual)
            SupervisorCommand.RevokeJimageFd -> assertEquals(SupervisorCommand.RevokeJimageFd, actual)
        }
    }

    private fun assertEventEquals(
        expected: SupervisorEvent,
        actual: SupervisorEvent,
    ) {
        when (expected) {
            is SupervisorEvent.Notification -> {
                assertTrue(actual is SupervisorEvent.Notification)
                actual as SupervisorEvent.Notification
                assertEquals(expected.notifId, actual.notifId)
                assertEquals(expected.pid, actual.pid)
                assertEquals(expected.nr, actual.nr)
                assertArrayEquals(expected.args, actual.args)
            }
            is SupervisorEvent.CommitOk -> {
                assertTrue(actual is SupervisorEvent.CommitOk)
                assertEquals(expected.notifId, (actual as SupervisorEvent.CommitOk).notifId)
            }
            is SupervisorEvent.CommitStale -> {
                assertTrue(actual is SupervisorEvent.CommitStale)
                assertEquals(expected.notifId, (actual as SupervisorEvent.CommitStale).notifId)
            }
            is SupervisorEvent.InspectionExpired -> {
                assertTrue(actual is SupervisorEvent.InspectionExpired)
                actual as SupervisorEvent.InspectionExpired
                assertEquals(expected.notifId, actual.notifId)
                assertEquals(expected.pid, actual.pid)
                assertEquals(expected.nr, actual.nr)
            }
            is SupervisorEvent.FutexCounts -> {
                assertTrue(actual is SupervisorEvent.FutexCounts)
                actual as SupervisorEvent.FutexCounts
                assertEquals(expected.requestId, actual.requestId)
                assertEquals(expected.counts, actual.counts)
            }
        }
    }
}
