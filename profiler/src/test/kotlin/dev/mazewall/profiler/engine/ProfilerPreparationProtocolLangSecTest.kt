package dev.mazewall.profiler.internal.engine

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.Random

/**
 * Deterministic LangSec canonical non-malleability checks for [ProfilerPreparationProtocol]
 * and algebraic join-semilattice laws for [BillOfBehavior].
 */
class ProfilerPreparationProtocolLangSecTest {
    @Test
    fun `seeded mutations of ProfilerPreparationProtocol request and response are non-malleable`() {
        val rng = Random(SEED)
        repeat(MUTATION_ITERATIONS) {
            val req = randomRequest(rng)
            val reqPacket = ProfilerPreparationProtocol.encodeRequest(req)
            val decodedReq = ProfilerPreparationProtocol.decodeRequest(reqPacket)
            assertEquals(req, decodedReq)
            assertArrayEquals(reqPacket, ProfilerPreparationProtocol.encodeRequest(decodedReq))

            val mutatedReq = mutatePacket(reqPacket, rng)
            checkNonMalleableRequest(mutatedReq)

            val event = randomConnectEvent(req)
            val respPacket = ProfilerPreparationProtocol.encodeResponse(req, event)
            val decodedEvent = ProfilerPreparationProtocol.decodeResponse(respPacket, req)
            assertEquals(event, decodedEvent)
            assertArrayEquals(respPacket, ProfilerPreparationProtocol.encodeResponse(req, decodedEvent))

            val mutatedResp = mutatePacket(respPacket, rng)
            checkNonMalleableResponse(mutatedResp, req)
        }
    }

    private fun checkNonMalleableRequest(packet: ByteArray) {
        val decoded =
            try {
                ProfilerPreparationProtocol.decodeRequest(packet)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        assertArrayEquals(packet, ProfilerPreparationProtocol.encodeRequest(decoded))
    }

    private fun checkNonMalleableResponse(
        packet: ByteArray,
        request: ProfilerPreparationProtocol.Request,
    ) {
        val decoded =
            try {
                ProfilerPreparationProtocol.decodeResponse(packet, request)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        assertArrayEquals(packet, ProfilerPreparationProtocol.encodeResponse(request, decoded))
    }

    @Test
    fun `BillOfBehavior plus satisfies join-semilattice laws across 500 seeded triples`() {
        val rng = Random(SEED xor 0x1234L)
        repeat(SEMILATTICE_ITERATIONS) {
            val a = randomBill(rng)
            val b = randomBill(rng)
            val c = randomBill(rng)

            // Identity
            assertEquals(a, a + BillOfBehavior.EMPTY)
            assertEquals(a, BillOfBehavior.EMPTY + a)
            // Idempotence
            assertEquals(a, a + a)
            // Commutativity
            assertEquals(a + b, b + a)
            // Associativity
            assertEquals((a + b) + c, a + (b + c))
        }
    }

    private fun randomRequest(rng: Random): ProfilerPreparationProtocol.Request {
        val id = rng.nextLong(1L, Long.MAX_VALUE)
        val pid = rng.nextInt(1, 65_535)
        val arch = if (rng.nextBoolean()) 0xC000003E.toInt() else 0xC00000B7.toInt()
        val args = LongArray(6) { rng.nextLong(0L, 1_000_000L) }
        return ProfilerPreparationProtocol.Request(SeccompNotification(id, pid, arch, 42, args), "CONNECT")
    }

    private fun randomConnectEvent(req: ProfilerPreparationProtocol.Request): SyscallEvent<SyscallEventState.Resolved> =
        SyscallEvent.fromEvidence(
            tid = Tid(req.notification.pid),
            syscallName = req.syscallName,
            args = req.notification.args.toList(),
            pathResolution = PathResolution.NotApplicable,
            connectResolution = ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 8080)),
        )

    private fun mutatePacket(
        original: ByteArray,
        rng: Random,
    ): ByteArray {
        val copy = original.copyOf()
        when (rng.nextInt(3)) {
            0 ->
                if (copy.isNotEmpty()) {
                    val idx = rng.nextInt(copy.size)
                    copy[idx] = (copy[idx].toInt() xor (1 shl rng.nextInt(8))).toByte()
                }
            1 -> return copy.copyOf(rng.nextInt(0, copy.size + 1))
            else -> return copy + byteArrayOf(rng.nextInt(256).toByte())
        }
        return copy
    }

    private fun randomBill(rng: Random): BillOfBehavior {
        val paths = listOf("/etc/hosts", "/tmp/a", "/var/log/app.log", "/lib/x86_64-linux-gnu/libc.so.6")
        val syscallPool = listOf(Syscall.OPENAT, Syscall.READ, Syscall.WRITE, Syscall.CONNECT, Syscall.EXECVE)
        val endpoints = listOf(NetworkEndpoint("127.0.0.1", 8080), NetworkEndpoint("10.0.0.1", 443))
        return BillOfBehavior(
            opens = paths.filter { rng.nextBoolean() }.toSet(),
            fsWritePaths = paths.filter { rng.nextBoolean() }.toSet(),
            syscalls = syscallPool.filter { rng.nextBoolean() }.toSet(),
            execs = paths.filter { rng.nextBoolean() }.toSet(),
            connects = endpoints.filter { rng.nextBoolean() }.toSet(),
            ioUringOps = listOf("IORING_OP_READ", "IORING_OP_OPENAT").filter { rng.nextBoolean() }.toSet(),
        )
    }

    private companion object {
        const val SEED = 0x5EED_6A01L
        const val MUTATION_ITERATIONS = 500
        const val SEMILATTICE_ITERATIONS = 500
    }
}
