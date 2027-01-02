@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.internal.testing.BarrierReleaseSink
import dev.mazewall.kernelhound.internal.testing.PendingBarrierArrival
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.charset.StandardCharsets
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
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE wallet")))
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
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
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
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE")))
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
        assertTrue(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE wallet SET balance")).matches(writeCtx))
        assertFalse(SyscallMatcher.on(SyscallTarget.SocketWrite(3306, "UPDATE wallet")).matches(writeCtx))
        assertTrue(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)).matches(writeCtx))
        assertTrue(SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("com.example.Wallet", "withdraw")).matches(writeCtx))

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
        assertFalse(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "audit.log")).matches(readOpenCtx))
        assertTrue(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "audit.log")).matches(writeOpenCtx))
        assertFalse(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "other.log")).matches(writeOpenCtx))
    }

    @Test
    fun `scopes TLS observation to matching socket port and ignores regular files`() {
        val writeMatcher = SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE"))
        val dbSocket = ObservedFdMetadata(12, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 12L)
        val httpsSocket = ObservedFdMetadata(13, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("93.184.216.34", 443), 2L, 1L, 13L)
        val tempFile = ObservedFdMetadata(14, FdKind.REGULAR_FILE_TEMP, false, "/tmp/tls.bin", null, 0L, 1L, 14L)

        assertTrue(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, dbSocket))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, httpsSocket))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(writeMatcher, tempFile))
        assertFalse(SyscallBarrierCoordinator.isTlsCandidateForMatcher(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "tls.bin")), tempFile))
        assertTrue(SyscallBarrierCoordinator.isTlsCandidateForMatcher(SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("com.example", "call")), httpsSocket))
    }

    @Test
    fun `routes general matchers including stackFrameMatching to RULE_IO_BOUNDARY or RULE_NON_BLOCKING`() {
        val writeMatcher = SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE"))
        val pathMatcher = SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "audit.log"))
        val stackMatcher = SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("com.example.Repo", "fetch"))

        assertEquals(
            dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.RULE_BARRIER,
            SyscallBarrierCoordinator.ruleMaskFor(writeMatcher),
        )
        assertEquals(
            dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.RULE_BARRIER or
                dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.RULE_BARRIER_OPEN,
            SyscallBarrierCoordinator.ruleMaskFor(pathMatcher),
        )
        assertEquals(
            dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.RULE_IO_BOUNDARY or
                dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.RULE_NON_BLOCKING,
            SyscallBarrierCoordinator.ruleMaskFor(stackMatcher),
        )
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(writeMatcher, Syscall.CONNECT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(pathMatcher, Syscall.OPENAT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, Syscall.CONNECT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, Syscall.READ))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(stackMatcher, Syscall.FSYNC))
    }

    @Test
    fun `SyscallBarrier create and builder enforce preconditions and expose fields`() {
        val created =
            SyscallBarrier
                .builder()
                .parties(3)
                .timeout(Duration.ofSeconds(1))
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .releaseOrder(BarrierReleaseOrder.FIFO_STAGGERED)
                .staggerDelay(Duration.ofMillis(10L))
                .onUnsupportedPlatform(dev.mazewall.kernelhound.api.OnUnsupportedPlatform.SKIP_ALWAYS)
                .build()
        assertEquals(3, created.parties)
        assertEquals(Duration.ofSeconds(1), created.timeout)
        assertEquals(BarrierReleaseOrder.FIFO_STAGGERED, created.releaseOrder)
        assertEquals(Duration.ofMillis(10L), created.staggerDelay)
        assertEquals(dev.mazewall.kernelhound.api.OnUnsupportedPlatform.SKIP_ALWAYS, created.onUnsupportedPlatform)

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
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .build()
                .timeout,
        )
        assertEquals(60_000 to 60_000L, SyscallBarrierCoordinator.computeTimeoutConfig(Duration.ofSeconds(120L)))
        assertEquals(100 to 50L, SyscallBarrierCoordinator.computeTimeoutConfig(Duration.ofMillis(50L)))
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallBarrier.builder().staggerDelay(Duration.ofMillis(-1L)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(0, "x")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(70_000)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("", "m")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("   ", "m")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("c", "")) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("c", "   ")) }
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
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE")))
                .build()

        // 0-of-2 with TLS ciphertext observed: block returns early before watchdog fires -> must fail closed with observedTlsCiphertext == true.
        val tlsCoord = SyscallBarrierCoordinator(barrier, sink)
        val tlsEx =
            org.junit.jupiter.api.assertThrows<dev.mazewall.kernelhound.api.BarrierTimeoutException> {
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
            org.junit.jupiter.api.assertThrows<dev.mazewall.kernelhound.api.BarrierTimeoutException> {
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

    @Test
    fun `socketWriteFromStack and writeFromStack are write-only, filter port and optional method, and match TLS ciphertext cleanly`() {
        val tlsSocket = ObservedFdMetadata(15, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 443), 9L, 1L, 15L)
        val otherPortSocket = ObservedFdMetadata(16, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 10L, 1L, 16L)
        val fileMeta = ObservedFdMetadata(17, FdKind.REGULAR_FILE_TEMP, false, "/tmp/audit.bin", null, 0L, 1L, 17L)
        val stack =
            listOf(
                StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2),
                StackTraceElement("com.example.PaymentClient", "charge", "PaymentClient.kt", 61),
            )
        val tlsPayload = String(byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x10, 0x7F), StandardCharsets.ISO_8859_1)

        val tlsWriteCtx =
            SyscallMatchContext(
                syscallName = "sendto",
                isWriteLike = true,
                fdMetadata = tlsSocket,
                pathOperand = null,
                payloadPreview = tlsPayload,
                looksLikeTlsAppData = true,
                stackProvider = { stack },
            )
        val otherPortCtx =
            SyscallMatchContext(
                syscallName = "sendto",
                isWriteLike = true,
                fdMetadata = otherPortSocket,
                pathOperand = null,
                payloadPreview = "SELECT 1",
                looksLikeTlsAppData = false,
                stackProvider = { stack },
            )
        val readCtx =
            SyscallMatchContext(
                syscallName = "read",
                isWriteLike = false,
                fdMetadata = tlsSocket,
                pathOperand = null,
                payloadPreview = "",
                looksLikeTlsAppData = false,
                stackProvider = { stack },
            )
        val fileWriteCtx =
            SyscallMatchContext(
                syscallName = "write",
                isWriteLike = true,
                fdMetadata = fileMeta,
                pathOperand = "/tmp/audit.bin",
                payloadPreview = "entry",
                looksLikeTlsAppData = false,
                stackProvider = { stack },
            )

        val byClassOnly = SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("com.example.PaymentClient"))
        val byClassAndMethod = SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("com.example.PaymentClient", "charge"))
        val wrongMethod = SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("com.example.PaymentClient", "refund"))
        val anyWriteStack = SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("com.example.PaymentClient"))
        val anyWriteMethod = SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("com.example.PaymentClient", "charge"))

        // Write-only category: never traps reads, openat, statx, or connect.
        assertEquals(TestProfilerRuntime.RULE_BARRIER, SyscallBarrierCoordinator.ruleMaskFor(byClassOnly))
        assertEquals(TestProfilerRuntime.RULE_BARRIER, SyscallBarrierCoordinator.ruleMaskFor(anyWriteStack))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(byClassOnly, Syscall.SENDTO))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(byClassOnly, Syscall.WRITEV))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(byClassOnly, Syscall.READ))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(byClassOnly, Syscall.OPENAT))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(byClassOnly, Syscall.STATX))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(anyWriteStack, Syscall.OPENAT))

        // TLS ciphertext passes socketWriteFromStack while port, method, and write-intent filters hold.
        assertTrue(byClassOnly.matches(tlsWriteCtx))
        assertTrue(byClassAndMethod.matches(tlsWriteCtx))
        assertFalse(wrongMethod.matches(tlsWriteCtx))
        assertFalse(byClassOnly.matches(otherPortCtx))
        assertFalse(byClassOnly.matches(readCtx))

        // writeFromStack matches across sockets and regular files, ignoring port.
        assertTrue(anyWriteStack.matches(tlsWriteCtx))
        assertTrue(anyWriteStack.matches(otherPortCtx))
        assertTrue(anyWriteMethod.matches(fileWriteCtx))
        assertFalse(anyWriteStack.matches(readCtx))

        // Diagnostic descriptions and matched-frame extraction.
        assertEquals(
            "SocketWrite(port=443)@stack(com.example.PaymentClient)",
            byClassOnly.describeForDiagnostics(),
        )
        assertEquals(
            "SocketWrite(port=443)@stack(com.example.PaymentClient#charge)",
            byClassAndMethod.describeForDiagnostics(),
        )
        assertEquals(
            "AnyWrite@stack(com.example.PaymentClient#charge)",
            anyWriteMethod.describeForDiagnostics(),
        )
        assertEquals(
            stack[1],
            byClassAndMethod.stackFilter.findMatchingFrame(stack),
        )
        assertEquals(
            "SocketWrite(port=5432, payload=\"UPDATE\")",
            SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE")).describeForDiagnostics(),
        )
        assertEquals(
            "SocketWrite(port=5432)",
            SyscallMatcher.on(SyscallTarget.SocketWrite(5432)).describeForDiagnostics(),
        )
        assertEquals(
            "FileWrite(path=\"audit.log\")",
            SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "audit.log")).describeForDiagnostics(),
        )
        assertEquals(
            "AnyTrapped@stack(com.example#charge)",
            SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of("com.example", "charge")).describeForDiagnostics(),
        )

        // Preconditions.
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(0), StackFrameFilter.Matching.of("com.example")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(70_000), StackFrameFilter.Matching.of("com.example")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("   ")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("com.example", "")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(443), StackFrameFilter.Matching.of("com.example", " \t ")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("   ")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("com.example", "")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of("com.example", " \t ")) }
    }

    @Test
    fun `nonStdioWriteFromStack rejects fd 0, 1, 2, and null fdMetadata, matches fd gt 2, and uses write-only stack-aware fast path`() {
        val stack =
            listOf(
                StackTraceElement("java.io.FileOutputStream", "writeBytes", "FileOutputStream.java", -2),
                StackTraceElement("com.example.McpClient", "sendFrame", "McpClient.kt", 77),
            )
        val nonStdioMatcher = SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.example.McpClient"))
        val nonStdioMethod = SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.example.McpClient", "sendFrame"))
        val wrongMethod = SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.example.McpClient", "other"))

        assertTrue(nonStdioMatcher.target is SyscallTarget.AnyWrite)
        assertTrue(nonStdioMatcher.stackFilter is StackFrameFilter.Matching)
        assertTrue((nonStdioMatcher.target as SyscallTarget.AnyWrite).nonStdioOnly)
        assertEquals(TestProfilerRuntime.RULE_BARRIER, SyscallBarrierCoordinator.ruleMaskFor(nonStdioMatcher))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(nonStdioMatcher, Syscall.WRITEV))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(nonStdioMatcher, Syscall.READ))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(nonStdioMatcher, Syscall.OPENAT))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(nonStdioMatcher, Syscall.STATX))

        fun ctxFor(
            fd: Int?,
            writeLike: Boolean = true,
        ): SyscallMatchContext =
            SyscallMatchContext(
                syscallName = if (writeLike) "write" else "read",
                isWriteLike = writeLike,
                fdMetadata = fd?.let { ObservedFdMetadata(it, FdKind.OTHER, false, null, null, 0L, 1L, it.toLong()) },
                pathOperand = null,
                payloadPreview = "frame",
                looksLikeTlsAppData = false,
                stackProvider = { stack },
            )

        assertFalse(nonStdioMatcher.matches(ctxFor(null)))
        assertFalse(nonStdioMatcher.matches(ctxFor(0)))
        assertFalse(nonStdioMatcher.matches(ctxFor(1)))
        assertFalse(nonStdioMatcher.matches(ctxFor(2)))
        assertFalse(nonStdioMatcher.matches(ctxFor(3, writeLike = false)))
        assertFalse(wrongMethod.matches(ctxFor(3)))
        assertTrue(nonStdioMatcher.matches(ctxFor(3)))
        assertTrue(nonStdioMethod.matches(ctxFor(7)))
        assertEquals(stack[1], nonStdioMethod.stackFilter.findMatchingFrame(stack))
        assertEquals(
            "AnyWrite(nonStdioOnly=true)@stack(com.example.McpClient)",
            nonStdioMatcher.describeForDiagnostics(),
        )
        assertEquals(
            "AnyWrite(nonStdioOnly=true)@stack(com.example.McpClient#sendFrame)",
            nonStdioMethod.describeForDiagnostics(),
        )
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("   ")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.example", "")) }
        assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.example", " \t ")) }
    }

    @Test
    fun `captures BarrierArrival timeline, UTF-16BE near-miss hex preview, stack origin, and early-return vs timeout wording`() {
        val utf16be = "UPDATE".toByteArray(StandardCharsets.UTF_16BE)
        val nearMissPreview = ViolationDiagnostics.formatNearMissPreview(utf16be)
        assertTrue(nearMissPreview.contains("ascii=\".U.P.D.A.T.E\""), nearMissPreview)
        assertTrue(nearMissPreview.contains("hex=00 55 00 50 00 44 00 41 00 54 00 45"), nearMissPreview)
        assertTrue(nearMissPreview.contains("(12B)"), nearMissPreview)

        val asciiPreview = ViolationDiagnostics.formatNearMissPreview("SELECT 1\n".toByteArray(StandardCharsets.UTF_8))
        assertEquals("\"SELECT 1\\n\" (9B)", asciiPreview)

        val released = CopyOnWriteArrayList<LongArray>()
        val sink = recordingSink(released, CopyOnWriteArrayList())
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofMillis(200L))
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432), StackFrameFilter.Matching.of("com.example.WalletRepo", "debit")))
                .build()

        // 1. Timeout path captures timeline arrivals, stale drop count, near-miss preview, and near-miss stack origin.
        val timeoutCoord = SyscallBarrierCoordinator(barrier, sink)
        val party1 =
            PendingBarrierArrival(
                tid = 5001,
                threadName = "vt-party-1",
                isVirtualThread = true,
                syscallName = "sendto",
                target = "peer=127.0.0.1:5432",
                payloadSnippet = "UPDATE wallet",
                matchedFrame = "com.example.WalletRepo.debit(WalletRepo.kt:42)",
            )
        val staleParty =
            PendingBarrierArrival(
                tid = 5002,
                threadName = "vt-stale",
                isVirtualThread = true,
                syscallName = "sendto",
                target = "peer=127.0.0.1:5432",
                payloadSnippet = "UPDATE wallet",
                matchedFrame = "com.example.WalletRepo.debit(WalletRepo.kt:42)",
            )
        assertTrue(timeoutCoord.onCandidateMatched(101L, observedTls = false, arrival = party1))
        assertTrue(timeoutCoord.onCandidateMatched(102L, observedTls = false, arrival = staleParty))
        timeoutCoord.onCommit(101L, valid = true)
        timeoutCoord.onCommit(102L, valid = false)
        timeoutCoord.recordNearMiss(nearMissPreview, "com.example.OtherRepo.readOnly(OtherRepo.kt:19)")
        timeoutCoord.onTimeout()

        val timeoutEx = timeoutCoord.timeoutExceptionOrNull()
        assertNotNull(timeoutEx)
        assertTrue(timeoutEx!!.timedOut)
        assertEquals(1, timeoutEx.arrivals.size)
        assertEquals(1, timeoutEx.arrivals[0].partyIndex)
        assertEquals(5001, timeoutEx.arrivals[0].tid)
        assertEquals("vt-party-1", timeoutEx.arrivals[0].threadName)
        assertTrue(timeoutEx.arrivals[0].isVirtualThread)
        assertEquals("com.example.WalletRepo.debit(WalletRepo.kt:42)", timeoutEx.arrivals[0].matchedFrame)
        val timeoutMsg = timeoutEx.message.orEmpty()
        assertTrue(timeoutMsg.contains("within timeout."), timeoutMsg)
        assertTrue(timeoutMsg.contains("Outcome: timed out after "), timeoutMsg)
        assertTrue(timeoutMsg.contains("Stale drops: 1"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Near misses: 1 write(s)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("hex=00 55 00 50"), timeoutMsg)
        assertTrue(timeoutMsg.contains("last write origin: com.example.OtherRepo.readOnly(OtherRepo.kt:19)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("#1  t=+"), timeoutMsg)
        assertTrue(timeoutMsg.contains("#2  (missing)"), timeoutMsg)

        // 2. Early block return before watchdog timeout sets timedOut=false and uses early-return wording.
        val earlyCoord = SyscallBarrierCoordinator(barrier, sink)
        earlyCoord.recordNearMiss(nearMissPreview, "com.example.WrongClass.exec(WrongClass.kt:8)")
        val earlyEx = earlyCoord.timeoutExceptionOrNull()
        assertNotNull(earlyEx)
        assertFalse(earlyEx!!.timedOut)
        val earlyMsg = earlyEx.message.orEmpty()
        assertTrue(earlyMsg.contains("before the block returned."), earlyMsg)
        assertTrue(earlyMsg.contains("Outcome: block returned early after "), earlyMsg)
        assertTrue(earlyMsg.contains("last write origin: com.example.WrongClass.exec(WrongClass.kt:8)"), earlyMsg)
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

    @Test
    fun `tryMatchAmbiguousPool matches unanimous pool candidates with matchedFrame and rejects mixed or non-empty-stack correlations`() {
        val matchingStack = listOf(StackTraceElement("com.acme.FfmWriter", "writePipe", "FfmWriter.java", 42))
        val otherStack = listOf(StackTraceElement("com.other.Reader", "readPipe", "Reader.java", 19))
        val c1 = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pool-0").unstarted {}, matchingStack)
        val c2 = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pool-1").unstarted {}, matchingStack)
        val cOther = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pool-2").unstarted {}, otherStack)
        val pipeMeta = ObservedFdMetadata(9, FdKind.OTHER, false, "pipe:[123]", null, 0L, 1L, 123L)
        val stdioMeta = ObservedFdMetadata(1, FdKind.OTHER, false, "pipe:[124]", null, 0L, 1L, 124L)
        val matcher = SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.acme.FfmWriter"))
        val pipeCtx = SyscallMatchContext("write", true, pipeMeta, null, "", false) { emptyList() }
        val stdioCtx = SyscallMatchContext("write", true, stdioMeta, null, "", false) { emptyList() }

        val unanimous =
            dev.mazewall.kernelhound.internal.testing
                .TaskCorrelation(1L, -1L, "ffm-pool-", false, false, emptyList(), "ffm-pool-", ambiguousPoolCandidates = listOf(c1, c2))
        val match = dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
            .tryMatchAmbiguousPool(matcher, pipeCtx, unanimous)
        assertNotNull(match)
        assertEquals("ffm-pool-* (pool=2)", match!!.threadLabel)
        assertEquals("com.acme.FfmWriter.writePipe(FfmWriter.java:42)", match.matchedFrame)

        assertNull(
            dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
            .tryMatchAmbiguousPool(matcher, stdioCtx, unanimous),
        )
        val mixed =
            dev.mazewall.kernelhound.internal.testing
                .TaskCorrelation(1L, -1L, "ffm-pool-", false, false, emptyList(), "ffm-pool-", ambiguousPoolCandidates = listOf(c1, cOther))
        assertNull(
            dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
            .tryMatchAmbiguousPool(matcher, pipeCtx, mixed),
        )
        val alreadyHasStack =
            dev.mazewall.kernelhound.internal.testing
                .TaskCorrelation(1L, -1L, "ffm-pool-", false, false, matchingStack, "ffm-pool-", ambiguousPoolCandidates = listOf(c1, c2))
        assertNull(
            dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
            .tryMatchAmbiguousPool(matcher, pipeCtx, alreadyHasStack),
        )
    }

    private class SampleInnerCaller

    @Test
    fun `Class overloads match top-level and inner frames, reject primitives and arrays, and emit dotless prefix hint on barrier timeout`() {
        val outerStack = listOf(StackTraceElement(SyscallBarrierCoordinatorTest::class.java.name, "call", "Test.kt", 1))
        val innerStack = listOf(StackTraceElement(SampleInnerCaller::class.java.name, "run", "Test.kt", 2))
        val dbMeta = ObservedFdMetadata(42, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 100L)
        val fileMeta = ObservedFdMetadata(43, FdKind.REGULAR_FILE_APP, false, "/tmp/out.bin", null, 0L, 1L, 101L)
        val writeDbOuter = SyscallMatchContext("write", true, dbMeta, null, "", false) { outerStack }
        val writeFileInner = SyscallMatchContext("write", true, fileMeta, "/tmp/out.bin", "", false) { innerStack }
        val openOuter = SyscallMatchContext("openat", false, fileMeta, "/tmp/out.bin", "", false) { outerStack }
        val connectDbInner = SyscallMatchContext("connect", false, dbMeta, null, "", false) { innerStack }

        assertTrue(SyscallMatcher.on(SyscallTarget.SocketWrite(5432), StackFrameFilter.Matching.of(SyscallBarrierCoordinatorTest::class.java, "call")).matches(writeDbOuter))
        assertTrue(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(SampleInnerCaller::class.java, "run")).matches(writeFileInner))
        assertTrue(SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of(SampleInnerCaller::class.java)).matches(writeFileInner))
        assertTrue(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(SampleInnerCaller::class.java, "run")).matches(writeFileInner))
        assertTrue(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(SyscallBarrierCoordinatorTest::class.java, "call")).matches(openOuter))
        assertTrue(SyscallMatcher.on(SyscallTarget.Connect(5432), StackFrameFilter.Matching.of(SampleInnerCaller::class.java, "run")).matches(connectDbInner))
        assertTrue(SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of(SampleInnerCaller::class.java, "run")).matches(writeFileInner))

        for (bad in listOf(Int::class.javaPrimitiveType!!, Void.TYPE, ByteArray::class.java)) {
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.SocketWrite(5432), StackFrameFilter.Matching.of(bad)) }
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(bad)) }
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of(bad)) }
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(bad)) }
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(bad)) }
            assertThrows<IllegalArgumentException> { StackFrameFilter.Matching.of(bad) }
            assertThrows<IllegalArgumentException> { SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of(bad, "m")) }
        }

        val sink = recordingSink(mutableListOf(), mutableListOf())
        val dotlessBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofMillis(10))
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of("Compressor")))
                .build()
        val dotlessCoord = SyscallBarrierCoordinator(dotlessBarrier, sink)
        dotlessCoord.recordNearMiss("x", "ch.qos.logback.Compressor.compress(Compressor.java:10)")
        dotlessCoord.onTimeout()
        val dotlessMsg = dotlessCoord.timeoutExceptionOrNull()!!.message.orEmpty()
        assertTrue(dotlessMsg.contains("has no package qualifier ('.')"), dotlessMsg)
        assertTrue(dotlessMsg.contains("Class<?> overload"), dotlessMsg)

        val qualBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofMillis(10))
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of("com.example.Compressor")))
                .build()
        val qualCoord = SyscallBarrierCoordinator(qualBarrier, sink)
        qualCoord.recordNearMiss("x", "ch.qos.logback.Compressor.compress(Compressor.java:10)")
        qualCoord.onTimeout()
        val qualMsg =
            qualCoord
                .timeoutExceptionOrNull()!!
                .message
                .orEmpty()
        assertFalse(qualMsg.contains("has no package qualifier ('.')"))

        val earlyCoord = SyscallBarrierCoordinator(dotlessBarrier, sink)
        earlyCoord.recordNearMiss("x", "ch.qos.logback.Compressor.compress(Compressor.java:10)")
        val earlyMsg =
            earlyCoord
                .timeoutExceptionOrNull()!!
                .message
                .orEmpty()
        assertTrue(earlyMsg.contains("has no package qualifier ('.')"), earlyMsg)

        val zeroMissCoord = SyscallBarrierCoordinator(dotlessBarrier, sink)
        zeroMissCoord.onTimeout()
        val zeroMissMsg =
            zeroMissCoord
                .timeoutExceptionOrNull()!!
                .message
                .orEmpty()
        assertFalse(zeroMissMsg.contains("has no package qualifier ('.')"), zeroMissMsg)

        val ctrlBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofMillis(10))
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of("Comp\u0007ressor")))
                .build()
        val ctrlCoord = SyscallBarrierCoordinator(ctrlBarrier, sink)
        ctrlCoord.recordNearMiss("x", "ch.qos.logback.Compressor.compress(Compressor.java:10)")
        ctrlCoord.onTimeout()
        val ctrlMsg =
            ctrlCoord
                .timeoutExceptionOrNull()!!
                .message
                .orEmpty()
        assertTrue(ctrlMsg.contains("classNamePrefix=\"Comp.ressor\"") && !ctrlMsg.contains('\u0007'), ctrlMsg)
    }
}
