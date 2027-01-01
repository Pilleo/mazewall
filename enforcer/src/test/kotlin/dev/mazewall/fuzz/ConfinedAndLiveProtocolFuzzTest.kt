package dev.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.enforcer.internal.supervisor.ConfinedBinding
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.HelperAncestry
import dev.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import dev.mazewall.enforcer.internal.supervisor.LiveObservationProtocol
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.SeccompNotification
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.ByteBuffer

class ConfinedAndLiveProtocolFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzConfinedHelperProtocol(provider: FuzzedDataProvider) {
        val raw = provider.consumeRemainingAsBytes()
        val decoded =
            try {
                ConfinedHelperProtocol.decode(raw)
            } catch (_: IllegalArgumentException) {
                return
            }
        assertArrayEquals(raw, ConfinedHelperProtocol.encode(decoded))
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzLiveObservationProtocol(provider: FuzzedDataProvider) {
        val prevSeq = provider.consumeLong(0L, 1_000L)
        val raw = provider.consumeRemainingAsBytes()
        val parsed =
            try {
                LiveObservationProtocol.parseRequest(raw, prevSeq)
            } catch (_: IllegalArgumentException) {
                return
            }
        val notif = SeccompNotification(parsed.notificationId, parsed.tid, parsed.arch, parsed.nr, parsed.args)
        val reencoded =
            when (parsed.kind) {
                dev.mazewall.enforcer.internal.supervisor.LiveObservationKind.Observe ->
                    LiveObservationProtocol.request(notif, parsed.sequence, parsed.deadline)
                dev.mazewall.enforcer.internal.supervisor.LiveObservationKind.Authorize ->
                    LiveObservationProtocol.authorizationRequest(notif, parsed.sequence, parsed.deadline)
            }
        assertArrayEquals(raw, reencoded)
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzStatefulLiveSequence(provider: FuzzedDataProvider) {
        val steps = provider.consumeInt(1, 10)
        var lastSeq = 0L
        repeat(steps) {
            val seq = provider.consumeLong(-2L, 50L)
            val notif = SeccompNotification(10L, 42, 0xC000003E.toInt(), 257, LongArray(6))
            val frame = LiveObservationProtocol.request(notif, seq, ConfinedDeadline(100_000L))
            if (seq > lastSeq && seq > 0L) {
                val parsed = LiveObservationProtocol.parseRequest(frame, lastSeq)
                assertEquals(seq, parsed.sequence)
                lastSeq = seq
            } else {
                assertThrows<IllegalArgumentException> {
                    LiveObservationProtocol.parseRequest(frame, lastSeq)
                }
            }
        }
    }

    @Test
    fun `regression seeds enforce canonical round-trips and structural HelperAncestry withLineage`() {
        val digest = "0".repeat(64)
        val binding = ConfinedBinding(HelperBinding(Pid(100), 200L, 1L, digest, digest), digest)
        val frame =
            ConfinedHelperProtocol.Frame.Control(
                ConfinedHelperProtocol.ControlTag.Ready,
                binding,
                ConfinedDeadline(9_999L),
            )
        val encoded = ConfinedHelperProtocol.encode(frame)
        assertArrayEquals(encoded, ConfinedHelperProtocol.encode(ConfinedHelperProtocol.decode(encoded)))

        val notif = SeccompNotification(7L, 42, 0xC000003E.toInt(), 257, LongArray(6))
        val authReq = LiveObservationProtocol.authorizationRequest(notif, 1L, ConfinedDeadline(5_000L))
        val denyResp = LiveObservationProtocol.authorizationResponse(authReq, LiveAuthorizationVerdict.Deny)
        val denyHeader = LiveObservationProtocol.parseAuthorizationHeader(authReq, denyResp, 0)
        assertTrue(denyHeader is dev.mazewall.enforcer.internal.supervisor.LiveAuthorizationHeader.Denied)

        val mutated = ByteBuffer.wrap(denyResp.copyOf()).apply { putInt(LiveObservationProtocol.REQUEST_BYTES + 4, 1) }.array()
        assertThrows<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authReq, mutated, 0)
        }

        val ancestryText =
            "uid=1,1,1,1\ngid=1,1,1,1\ngroups=\ncapInh=0000000000000000\ncapPrm=0000000000000000\n" +
                "capEff=0000000000000000\ncapBnd=0000000000000000\ncapAmb=0000000000000000\n" +
                "pidNs=(dev=1,ino=1)\nmountNs=(dev=1,ino=2)\nuserNs=(dev=1,ino=3)\n" +
                "timeNs=(dev=1,ino=4)\ntimeChildNs=(dev=1,ino=4)\nmonotonicOffsetSec=0\nmonotonicOffsetNsec=0\n" +
                "uidMap=$digest\ngidMap=$digest\nrootKey=(dev=1,ino=5)\nmountViewDigest=$digest\n" +
                "noNewPrivs=0\nseccomp=0\nseccompFilters=0\nlineage=bootstrap-v1\n"
        val parsed = HelperAncestry.parse(ancestryText)
        val tier1 = parsed.withLineage(HelperSecurityObservation.Lineage.Tier1)
        assertTrue(tier1.canonical.endsWith("lineage=tier1-v1\n"))
        assertEquals(ancestryText.replace("lineage=bootstrap-v1\n", "lineage=tier1-v1\n"), tier1.canonical)

        // Regression test for issue #1058: invalid UTF-8 inside Read suffix must throw IllegalArgumentException (not CharacterCodingException).
        val readFrame =
            ConfinedHelperProtocol.encode(
                ConfinedHelperProtocol.Frame.Read(
                    request =
                        dev.mazewall.enforcer.internal.supervisor.ConfinedReadRequest(
                            binding = binding,
                            id = 1L,
                            purpose = dev.mazewall.enforcer.internal.supervisor.HelperPurpose.Application,
                            index = 0,
                            suffix = "a",
                        ),
                    deadline = ConfinedDeadline(9_999L),
                ),
            )
        readFrame[readFrame.lastIndex] = 0xFF.toByte()
        assertThrows<IllegalArgumentException> {
            ConfinedHelperProtocol.decode(readFrame)
        }
    }
}
