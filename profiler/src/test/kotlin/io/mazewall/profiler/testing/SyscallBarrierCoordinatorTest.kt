@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.profiler.api.BarrierReleaseOrder
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.SyscallBarrier
import io.mazewall.profiler.api.SyscallMatchContext
import io.mazewall.profiler.api.SyscallMatchers
import io.mazewall.profiler.internal.testing.BarrierReleaseSink
import io.mazewall.profiler.internal.testing.SyscallBarrierCoordinator
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList

class SyscallBarrierCoordinatorTest {
    @Test
    fun `holds 2 committed parties, ignores CommitStale, and releases simultaneously`() {
        val releasedBatches = CopyOnWriteArrayList<LongArray>()
        val sink = recordingSink(releasedBatches, CopyOnWriteArrayList())
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(2))
                .matcher(SyscallMatchers.socketWriteContaining(5432, "UPDATE wallet"))
                .releaseOrder(BarrierReleaseOrder.SIMULTANEOUS)
                .build()
        val coord = SyscallBarrierCoordinator(barrier, sink)

        assertTrue(coord.onCandidateMatched(notifId = 10L, observedTls = false))
        assertTrue(coord.onCandidateMatched(notifId = 11L, observedTls = false))
        assertTrue(coord.onCandidateMatched(notifId = 12L, observedTls = false))

        // CommitStale for 11 must not count as an arrival
        coord.onCommit(10L, valid = true)
        coord.onCommit(11L, valid = false)
        assertTrue(releasedBatches.isEmpty())

        // Second valid commit releases [10, 12] simultaneously
        coord.onCommit(12L, valid = true)
        assertEquals(1, releasedBatches.size)
        assertEquals(listOf(10L, 12L), releasedBatches[0].toList())
        assertNull(coord.timeoutExceptionOrNull())
    }

    @Test
    fun `releases FIFO_STAGGERED parties in arrival order via staggered sink`() {
        val releasedBatches = CopyOnWriteArrayList<LongArray>()
        val staggeredBatches = CopyOnWriteArrayList<Pair<Long, List<Long>>>()
        val sink = recordingSink(releasedBatches, staggeredBatches)
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(2))
                .releaseOrder(BarrierReleaseOrder.FIFO_STAGGERED)
                .staggerDelay(Duration.ofMillis(25L))
                .matcher(SyscallMatchers.socketWriteToPort(5432))
                .build()
        val coord = SyscallBarrierCoordinator(barrier, sink)

        assertTrue(coord.onCandidateMatched(20L, observedTls = false))
        assertTrue(coord.onCandidateMatched(21L, observedTls = false))
        coord.onCommit(20L, valid = true)
        coord.onCommit(21L, valid = true)

        assertTrue(releasedBatches.isEmpty())
        assertEquals(listOf(25L to listOf(20L, 21L)), staggeredBatches.toList())
    }

    @Test
    fun `timeout releases held notifications and flags observedTlsCiphertext with actionable hint`() {
        val releasedBatches = CopyOnWriteArrayList<LongArray>()
        val sink = recordingSink(releasedBatches, CopyOnWriteArrayList())
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofMillis(100L))
                .matcher(SyscallMatchers.socketWriteContaining(5432, "UPDATE"))
                .build()
        val coord = SyscallBarrierCoordinator(barrier, sink)

        coord.recordTlsSample(observedTls = true)
        assertTrue(coord.onCandidateMatched(30L, observedTls = false))
        coord.onCommit(30L, valid = true)

        coord.onTimeout()
        assertEquals(1, releasedBatches.size)
        assertEquals(listOf(30L), releasedBatches[0].toList())

        val ex = coord.timeoutExceptionOrNull()
        assertNotNull(ex)
        assertEquals(1, ex!!.arrivedParties)
        assertEquals(2, ex.expectedParties)
        assertTrue(ex.observedTlsCiphertext)
        assertTrue(ex.message!!.contains("TLS", ignoreCase = true))
        assertTrue(ex.message!!.contains("connection pool", ignoreCase = true))
    }

    @Test
    fun `SyscallMatchers match socket write payload, file path, and lazy stack frames`() {
        val dbMeta = ObservedFdMetadata(12, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 12L)
        val writeCtx =
            SyscallMatchContext(
                syscallName = "writev",
                isWriteLike = true,
                fdMetadata = dbMeta,
                pathOperand = null,
                payloadPreview = "UPDATE wallet SET balance=20",
                looksLikeTlsAppData = false,
                stackProvider = { listOf(StackTraceElement("com.example.WalletService", "withdraw", "WalletService.kt", 42)) },
            )
        assertTrue(SyscallMatchers.socketWriteContaining(5432, "UPDATE wallet SET balance").matches(writeCtx))
        assertFalse(SyscallMatchers.socketWriteContaining(3306, "UPDATE wallet").matches(writeCtx))
        assertTrue(SyscallMatchers.socketWriteToPort(5432).matches(writeCtx))
        assertTrue(SyscallMatchers.stackFrameMatching("com.example.Wallet", "withdraw").matches(writeCtx))

        val readOpenCtx =
            SyscallMatchContext(
                syscallName = "openat",
                isWriteLike = false,
                fdMetadata = null,
                pathOperand = "/tmp/orders/audit.log",
                payloadPreview = "",
                looksLikeTlsAppData = false,
                stackProvider = { emptyList() },
            )
        val writeOpenCtx =
            SyscallMatchContext(
                syscallName = "openat",
                isWriteLike = true,
                fdMetadata = null,
                pathOperand = "/tmp/orders/audit.log",
                payloadPreview = "",
                looksLikeTlsAppData = false,
                stackProvider = { emptyList() },
            )
        assertFalse(SyscallMatchers.fileWritePathContaining("audit.log").matches(readOpenCtx))
        assertTrue(SyscallMatchers.fileWritePathContaining("audit.log").matches(writeOpenCtx))
        assertFalse(SyscallMatchers.fileWritePathContaining("other.log").matches(writeOpenCtx))
    }

    @Test
    fun `scopes TLS observation to matching socket port and ignores regular files`() {
        val writeMatcher = SyscallMatchers.socketWriteContaining(5432, "UPDATE")
        val dbSocket = ObservedFdMetadata(12, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 12L)
        val httpsSocket = ObservedFdMetadata(13, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("93.184.216.34", 443), 2L, 1L, 13L)
        val tempFile = ObservedFdMetadata(14, FdKind.REGULAR_FILE_TEMP, false, "/tmp/tls.bin", null, 0L, 1L, 14L)

        assertTrue(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, dbSocket))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, httpsSocket))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, tempFile))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(SyscallMatchers.fileWritePathContaining("tls.bin"), tempFile))
        assertTrue(SyscallBarrierCoordinator.isTlsCandidateForMatcher(SyscallMatchers.stackFrameMatching("com.example", "call"), httpsSocket))
    }

    @Test
    fun `routes general matchers including stackFrameMatching to RULE_IO_BOUNDARY or RULE_NON_BLOCKING`() {
        val writeMatcher = SyscallMatchers.socketWriteContaining(5432, "UPDATE")
        val pathMatcher = SyscallMatchers.fileWritePathContaining("audit.log")
        val stackMatcher = SyscallMatchers.stackFrameMatching("com.example.Repo", "fetch")

        assertEquals(
            io.mazewall.profiler.internal.testing.TestProfilerRuntime.RULE_BARRIER,
            SyscallBarrierCoordinator.ruleMaskFor(writeMatcher),
        )
        assertEquals(
            io.mazewall.profiler.internal.testing.TestProfilerRuntime.RULE_BARRIER or
                io.mazewall.profiler.internal.testing.TestProfilerRuntime.RULE_BARRIER_OPEN,
            SyscallBarrierCoordinator.ruleMaskFor(pathMatcher),
        )
        assertEquals(
            io.mazewall.profiler.internal.testing.TestProfilerRuntime.RULE_IO_BOUNDARY or
                io.mazewall.profiler.internal.testing.TestProfilerRuntime.RULE_NON_BLOCKING,
            SyscallBarrierCoordinator.ruleMaskFor(stackMatcher),
        )
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(writeMatcher, io.mazewall.profiler.internal.testing.ObservedTestSyscall.CONNECT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(pathMatcher, io.mazewall.profiler.internal.testing.ObservedTestSyscall.OPENAT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, io.mazewall.profiler.internal.testing.ObservedTestSyscall.CONNECT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, io.mazewall.profiler.internal.testing.ObservedTestSyscall.READ))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, io.mazewall.profiler.internal.testing.ObservedTestSyscall.FSYNC))
    }

    @Test
    fun `SyscallBarrier create and builder enforce preconditions and expose fields`() {
        val created =
            SyscallBarrier.create(
                parties = 3,
                timeout = Duration.ofSeconds(1),
                matcher = SyscallMatchers.socketWriteToPort(5432),
                releaseOrder = BarrierReleaseOrder.FIFO_STAGGERED,
                staggerDelay = Duration.ofMillis(10L),
                onUnsupportedPlatform = io.mazewall.profiler.api.OnUnsupportedPlatform.SKIP_ALWAYS,
            )
        assertEquals(3, created.parties)
        assertEquals(Duration.ofSeconds(1), created.timeout)
        assertEquals(BarrierReleaseOrder.FIFO_STAGGERED, created.releaseOrder)
        assertEquals(Duration.ofMillis(10L), created.staggerDelay)
        assertEquals(io.mazewall.profiler.api.OnUnsupportedPlatform.SKIP_ALWAYS, created.onUnsupportedPlatform)

        org.junit.jupiter.api
            .assertThrows<IllegalStateException> { SyscallBarrier.builder().build() }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallBarrier.builder().parties(0) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallBarrier.builder().timeout(Duration.ZERO) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallBarrier.builder().timeout(Duration.ofSeconds(61L)) }
        assertEquals(
            Duration.ofSeconds(60L),
            SyscallBarrier
                .builder()
                .timeout(Duration.ofSeconds(60L))
                .matcher(SyscallMatchers.socketWriteToPort(5432))
                .build()
                .timeout,
        )
        assertEquals(60_000 to 60_000L, SyscallBarrierCoordinator.computeTimeoutConfig(Duration.ofSeconds(120L)))
        assertEquals(100 to 50L, SyscallBarrierCoordinator.computeTimeoutConfig(Duration.ofMillis(50L)))
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallBarrier.builder().staggerDelay(Duration.ofMillis(-1L)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.socketWriteContaining(0, "x") }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.socketWriteContaining(5432, "") }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.socketWriteToPort(70_000) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.fileWritePathContaining("") }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.stackFrameMatching("", "m") }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatchers.stackFrameMatching("c", "") }
    }

    @Test
    fun `early normal block completion fails closed with BarrierTimeoutException and preserves TLS hint while leaving block exceptions unmasked`() {
        val released = CopyOnWriteArrayList<LongArray>()
        val sink = recordingSink(released, CopyOnWriteArrayList())
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(10L))
                .matcher(SyscallMatchers.socketWriteContaining(5432, "UPDATE"))
                .build()

        // 0-of-2 with TLS ciphertext observed: block returns early before watchdog fires -> must fail closed with observedTlsCiphertext == true.
        val tlsCoord = SyscallBarrierCoordinator(barrier, sink)
        val tlsEx =
            org.junit.jupiter.api.assertThrows<io.mazewall.profiler.api.BarrierTimeoutException> {
                SyscallBarrierCoordinator.executeWithRunner(
                    coordinator = tlsCoord,
                    watchdogTimeoutMs = 10_000L,
                    withHandler = { it() },
                ) {
                    tlsCoord.recordTlsSample(true)
                }
            }
        assertEquals(0, tlsEx.arrivedParties)
        assertEquals(2, tlsEx.expectedParties)
        assertTrue(tlsEx.observedTlsCiphertext)

        // 1-of-2 early normal return -> must throw BarrierTimeoutException(1, 2, false) and release held ID in finally.
        val partialCoord = SyscallBarrierCoordinator(barrier, sink)
        val partialEx =
            org.junit.jupiter.api.assertThrows<io.mazewall.profiler.api.BarrierTimeoutException> {
                SyscallBarrierCoordinator.executeWithRunner(
                    coordinator = partialCoord,
                    watchdogTimeoutMs = 10_000L,
                    withHandler = { it() },
                ) {
                    assertTrue(partialCoord.onCandidateMatched(77L, observedTls = false))
                    partialCoord.onCommit(77L, valid = true)
                }
            }
        assertEquals(1, partialEx.arrivedParties)
        assertEquals(2, partialEx.expectedParties)
        assertFalse(partialEx.observedTlsCiphertext)
        assertTrue(released.any { 77L in it }, "Held notification 77 must be released in finally")

        // 2-of-2 satisfied -> returns block value cleanly.
        val okCoord = SyscallBarrierCoordinator(barrier, sink)
        val okValue =
            SyscallBarrierCoordinator.executeWithRunner(
                coordinator = okCoord,
                watchdogTimeoutMs = 10_000L,
                withHandler = { it() },
            ) {
                assertTrue(okCoord.onCandidateMatched(80L, observedTls = false))
                assertTrue(okCoord.onCandidateMatched(81L, observedTls = false))
                okCoord.onCommit(80L, valid = true)
                okCoord.onCommit(81L, valid = true)
                "satisfied"
            }
        assertEquals("satisfied", okValue)

        // block() throwing an exception while 0-of-2 must propagate unmasked (never replaced by BarrierTimeoutException).
        val failCoord = SyscallBarrierCoordinator(barrier, sink)
        val boom =
            org.junit.jupiter.api.assertThrows<IllegalStateException> {
                SyscallBarrierCoordinator.executeWithRunner<Unit>(
                    coordinator = failCoord,
                    watchdogTimeoutMs = 10_000L,
                    withHandler = { it() },
                ) {
                    assertTrue(failCoord.onCandidateMatched(90L, observedTls = false))
                    failCoord.onCommit(90L, valid = true)
                    throw IllegalStateException("workload-boom")
                }
            }
        assertEquals("workload-boom", boom.message)
        assertTrue(released.any { 90L in it }, "Held notification 90 must be released when block throws")
    }

    private fun recordingSink(
        immediate: MutableList<LongArray>,
        staggered: MutableList<Pair<Long, List<Long>>>,
    ): BarrierReleaseSink =
        object : BarrierReleaseSink {
            override fun release(notifIds: LongArray) {
                immediate += notifIds
            }

            override fun scheduleStaggered(
                delayMillis: Long,
                notifIds: LongArray,
            ) {
                staggered += delayMillis to notifIds.toList()
            }
        }
}
