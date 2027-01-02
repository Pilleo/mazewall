@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierTimeoutDiagnostics
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.CallAttribution
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IntThrowingConsumer
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.api.SocketIdentity
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.kernelhound.internal.testing.ContentionBudgetRunner
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class ViolationDiagnosticsTest {
    @Test
    fun `every ViolationRule entry has a concrete non-blank pure-ASCII remediation hint`() {
        val hints = ViolationRule.entries.map { rule -> rule to ViolationDiagnostics.remediationHint(rule) }
        assertEquals(30, hints.size)
        for ((rule, hint) in hints) {
            assertTrue(hint.isNotBlank(), "Remediation hint for $rule must not be blank")
            assertTrue(hint.all { it.code in 0x20..0x7E }, "Hint for $rule must be pure ASCII: $hint")
        }
        assertEquals(hints.size, hints.map { it.second }.toSet().size, "Every ViolationRule should have a distinct actionable hint")
    }

    @Test
    fun `formatViolationReport omits syscall and tid for synthetic scope-close violations and formats real syscalls`() {
        val synthetic =
            KernelViolation(
                rule = ViolationRule.FD_LEAK_DETECTED,
                syscallName = "scope-close",
                syscallNumber = -1,
                thread = ViolationThread(tid = 0, logicalThreadId = 1L, threadName = "main", isVirtualThread = false),
                timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
                fdMetadata = null,
                detail = "Descriptor fd=22 (/tmp/leak.bin) remained open after scope closed",
                stackTrace = emptyList(),
            )
        val syntheticReport = synthetic.formatReport()
        assertTrue(syntheticReport.contains("[FD_LEAK_DETECTED] (at scope close)"), syntheticReport)
        assertFalse(syntheticReport.contains("Syscall:"), "Synthetic violation must omit Syscall line: $syntheticReport")
        assertFalse(syntheticReport.contains("tid=0"), "Synthetic violation must omit bogus tid=0: $syntheticReport")
        assertTrue(syntheticReport.contains("Detail: Descriptor fd=22 (/tmp/leak.bin)"), syntheticReport)
        assertTrue(syntheticReport.contains("Hint: "), syntheticReport)
        assertPureAscii(syntheticReport)

        val real =
            KernelViolation(
                rule = ViolationRule.ORPHANED_ASYNC_IO,
                syscallName = "write",
                syscallNumber = 1,
                thread = ViolationThread(tid = 4123, logicalThreadId = 77L, threadName = "orphan-vt", isVirtualThread = true),
                timing = ViolationTiming(offsetMillis = 21.4, afterScopeClose = true),
                fdMetadata = ObservedFdMetadata(19, FdKind.REGULAR_FILE_TEMP, false, "/tmp/late.log", null, 0L, 1L, 19L),
                detail = "I/O issued after scope 'order-tx' closed (path=/tmp/late.log)",
                stackTrace =
                    listOf(
                        StackTraceElement("sun.nio.ch.FileDispatcherImpl", "write0", "FileDispatcherImpl.java", -2),
                        StackTraceElement("java.nio.file.Files", "writeString", "Files.java", 3290),
                        StackTraceElement("com.acme.OrderAudit", "flushAsync", "OrderAudit.kt", 64),
                    ),
            )
        val realReport = real.formatReport()
        assertTrue(realReport.contains("[ORPHANED_ASYNC_IO] (+21.4ms AFTER scope closed)"), realReport)
        assertTrue(realReport.contains("Syscall: write (#1) | tid=4123 | thread=orphan-vt [virtual]"), realReport)
        assertTrue(realReport.contains("FD: fd=19"), realReport)
        assertTrue(realReport.contains("Origin: com.acme.OrderAudit.flushAsync(OrderAudit.kt:64)"), realReport)
        assertTrue(realReport.contains("Hint: "), realReport)
        assertTrue(realReport.contains("... 1 JDK/framework frame folded (java.nio)"), realReport)
        assertTrue(realReport.contains("> com.acme.OrderAudit.flushAsync(OrderAudit.kt:64)"), realReport)
        assertPureAscii(realReport)
    }

    @Test
    fun `formatAssertionErrorMessage includes summary counts and caps detailed output at 10 violations with overflow note`() {
        val violations =
            (1..12).map { idx ->
                val rule =
                    when {
                        idx <= 9 -> ViolationRule.FORBID_DISK_IO
                        idx <= 11 -> ViolationRule.FORBID_EXTERNAL_NETWORK
                        else -> ViolationRule.FORBID_DNS_LOOKUP
                    }
                KernelViolation(
                    rule = rule,
                    syscallName = "openat",
                    syscallNumber = 257,
                    thread =
                        ViolationThread(
                            tid = 100 + idx,
                            logicalThreadId = idx.toLong(),
                            threadName = "w-$idx",
                            isVirtualThread = false,
                        ),
                    timing = ViolationTiming(offsetMillis = idx.toDouble(), afterScopeClose = false),
                    fdMetadata = null,
                    detail = "violation-$idx",
                    stackTrace = emptyList(),
                )
            }
        val err = MazewallAssertionError("checkout", violations)
        val msg = err.message.orEmpty()
        assertTrue(msg.startsWith("MazewallAssertionError: 12 kernel boundary violation(s) in scope 'checkout'"), msg)
        assertTrue(msg.contains("Summary: FORBID_DISK_IO x9, FORBID_EXTERNAL_NETWORK x2, FORBID_DNS_LOOKUP x1"), msg)
        assertTrue(msg.contains("[10] "), msg)
        assertFalse(msg.contains("[11] "), "Should cap detailed violations at 10: $msg")
        assertTrue(
            msg.contains("... and 2 more violation(s) (inspect MazewallAssertionError.violations for full list)."),
            msg,
        )
        assertEquals(12, err.violations.size)
        assertPureAscii(msg)
    }

    @Test
    fun `BarrierTimeoutException renders ASCII timeline, near misses, early-return vs timeout wording, and TLS stack-matcher hint`() {
        val arrival =
            BarrierArrival(
                partyIndex = 1,
                elapsedMillis = 12L,
                tid = 2001,
                threadName = "worker-1",
                isVirtualThread = true,
                syscallName = "sendto",
                target = "peer=127.0.0.1:5432",
                payloadSnippet = "UPDATE wallet",
                matchedFrame = "com.acme.WalletRepo.debit(WalletRepo.kt:42)",
            )
        val timeoutEx =
            BarrierTimeoutException(
                arrivedParties = 1,
                expectedParties = 2,
                observedTlsCiphertext = false,
                diagnostics =
                    BarrierTimeoutDiagnostics(
                        arrivals = listOf(arrival),
                        elapsedMillis = 250L,
                        timedOut = true,
                        matcherDescription = "socketWriteFromStack(port=5432, classPrefix=\"com.acme.WalletRepo\", method=\"debit\")",
                        releaseDescription = "SIMULTANEOUS (timeout=250ms)",
                        staleDrops = 1,
                        nonMatchingTargetWrites = 3,
                        lastNearMissPreview = "ascii=\".U.P.D.A.T.E\" hex=00 55 00 50 00 44 00 41 00 54 00 45 (12B)",
                        lastNearMissOrigin = "com.acme.OtherRepo.select(OtherRepo.kt:15)",
                    ),
            )
        val timeoutMsg = timeoutEx.message.orEmpty()
        assertEquals(listOf(arrival), timeoutEx.arrivals)
        assertEquals(250L, timeoutEx.elapsedMillis)
        assertTrue(timeoutEx.timedOut)
        assertTrue(timeoutMsg.contains("Only 1 of 2 parties reached the syscall barrier within timeout."), timeoutMsg)
        assertTrue(timeoutMsg.contains("Matcher: socketWriteFromStack(port=5432"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Release: SIMULTANEOUS (timeout=250ms)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Outcome: timed out after 250ms"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Timeline (0ms --- 250ms):"), timeoutMsg)
        assertTrue(timeoutMsg.contains("#1  t=+12ms  tid=2001 (worker-1, virtual)  sendto  peer=127.0.0.1:5432"), timeoutMsg)
        assertTrue(timeoutMsg.contains("[frame: com.acme.WalletRepo.debit(WalletRepo.kt:42)]"), timeoutMsg)
        assertTrue(timeoutMsg.contains("#2  (missing)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Stale drops: 1"), timeoutMsg)
        assertTrue(timeoutMsg.contains("Near misses: 3 write(s)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("last preview: ascii=\".U.P.D.A.T.E\" hex=00 55"), timeoutMsg)
        assertTrue(timeoutMsg.contains("last write origin: com.acme.OtherRepo.select(OtherRepo.kt:15)"), timeoutMsg)
        assertTrue(timeoutMsg.contains("connection pool", ignoreCase = true), timeoutMsg)
        assertPureAscii(timeoutMsg)

        val earlyTlsEx =
            BarrierTimeoutException(
                arrivedParties = 0,
                expectedParties = 2,
                observedTlsCiphertext = true,
                diagnostics =
                    BarrierTimeoutDiagnostics(
                        elapsedMillis = 18L,
                        timedOut = false,
                        matcherDescription = "socketWriteContaining(port=443, substring=\"POST\")",
                        nonMatchingTargetWrites = 2,
                        lastNearMissPreview = "ascii=\".....\" hex=17 03 03 00 10 (5B)",
                    ),
            )
        val earlyMsg = earlyTlsEx.message.orEmpty()
        assertFalse(earlyTlsEx.timedOut)
        assertTrue(earlyMsg.contains("Only 0 of 2 parties reached the syscall barrier before the block returned."), earlyMsg)
        assertTrue(earlyMsg.contains("Outcome: block returned early after 18ms (before timeout)"), earlyMsg)
        assertTrue(earlyMsg.contains("TLS", ignoreCase = true), earlyMsg)
        assertTrue(earlyMsg.contains("SyscallMatcher.on(SyscallTarget.SocketWrite"), earlyMsg)
        assertPureAscii(earlyMsg)

        val stackAwareTlsEx =
            BarrierTimeoutException(
                arrivedParties = 0,
                expectedParties = 2,
                observedTlsCiphertext = true,
                diagnostics =
                    BarrierTimeoutDiagnostics(
                        elapsedMillis = 120L,
                        timedOut = true,
                        matcherDescription = "socketWriteFromStack(port=443, classPrefix=\"com.acme.\", method=\"send\")",
                        nonMatchingTargetWrites = 3,
                        lastNearMissPreview = "ascii=\".....\" hex=17 03 03 00 10 (5B)",
                        lastNearMissOrigin = "com.acme.OtherClient.post(OtherClient.kt:55)",
                        isStackAwareMatcher = true,
                    ),
            )
        val stackMsg = stackAwareTlsEx.message.orEmpty()
        assertTrue(stackAwareTlsEx.observedTlsCiphertext)
        assertFalse(stackMsg.contains("preventing plaintext payload matching"), stackMsg)
        assertFalse(stackMsg.contains("consider SyscallMatcher.on(SyscallTarget.SocketWrite"), stackMsg)
        assertTrue(stackMsg.contains("Compare classNamePrefix/methodName against 'last write origin'"), stackMsg)
        assertTrue(stackMsg.contains("KernelHound.wrap(...)"), stackMsg)
        assertPureAscii(stackMsg)
    }

    @Test
    fun `ScopedBillOfBehavior formats socket cookies in hex and folds JFR stack traces`() {
        val attr =
            CallAttribution.JfrStackTrace(
                threadName = "http-worker-1",
                frames =
                    listOf(
                        "sun.nio.ch.NioSocketImpl.implWrite:414",
                        "java.net.SocketOutputStream.write:150",
                        "com.acme.ExternalClient.send:77",
                        "org.junit.jupiter.engine.Node.execute:12",
                    ),
            )
        val sbob =
            ScopedBillOfBehavior(
                scopeName = "egress-check",
                effects =
                    listOf(
                        SbobEffect.TcpTransfer("93.184.216.34", 443, 128L, SocketIdentity(0x1a2bL, 99L), attr),
                        SbobEffect.VanishedSocket("127.0.0.1", 5432, SocketIdentity(0xffL, 100L)),
                    ),
            )
        val err = assertThrows<SbobAssertionError> { sbob.assertNoTcp() }
        val msg = err.message.orEmpty()
        assertTrue(msg.contains("cookie=0x1a2b"), msg)
        assertTrue(msg.contains("cookie=0xff"), msg)
        assertTrue(msg.contains("... 1 JDK/framework frame folded (java.net)"), msg)
        assertTrue(msg.contains("> com.acme.ExternalClient.send:77"), msg)
        assertPureAscii(msg)
    }

    @Test
    fun `formats bit-63-set negative SO_COOKIE values as unsigned 64-bit hex`() {
        val sbob =
            ScopedBillOfBehavior(
                scopeName = "unsigned-cookie-check",
                effects =
                    listOf(
                        SbobEffect.TcpTransfer(
                            "93.184.216.34",
                            443,
                            64L,
                            SocketIdentity(-1L, 201L),
                            CallAttribution.NativeOrUnmatched,
                        ),
                        SbobEffect.VanishedSocket("127.0.0.1", 5432, SocketIdentity(Long.MIN_VALUE, 202L)),
                    ),
            )
        val err = assertThrows<SbobAssertionError> { sbob.assertNoTcp() }
        val msg = err.message.orEmpty()
        assertTrue(msg.contains("cookie=0xffffffffffffffff"), msg)
        assertTrue(msg.contains("cookie=0x8000000000000000"), msg)
        assertFalse(msg.contains("cookie=0x-"), msg)
        assertPureAscii(msg)

        val maxCookieMeta = ObservedFdMetadata(20, FdKind.DB_SOCKET, false, null, null, -1L, 1L, 20L).toString()
        val minCookieMeta = ObservedFdMetadata(21, FdKind.DB_SOCKET, false, null, null, Long.MIN_VALUE, 1L, 21L).toString()
        assertTrue(maxCookieMeta.contains("cookie=0xffffffffffffffff"), maxCookieMeta)
        assertTrue(minCookieMeta.contains("cookie=0x8000000000000000"), minCookieMeta)
        assertFalse(maxCookieMeta.contains("cookie=0x-"), maxCookieMeta)
        assertFalse(minCookieMeta.contains("cookie=0x-"), minCookieMeta)
    }

    @Test
    fun `ContentionBudgetRunner includes perWorker tid breakdown in FUTEX_CONTENTION_BUDGET_EXCEEDED detail`() {
        val spec =
            ContentionBudgetSpec
                .builder()
                .scopeName("lock-burst")
                .workers(2)
                .warmupIterations(1)
                .measuredIterations(1)
                .maxFutexWaits(1L)
                .build()
        val observedTids = ArrayList<Int>()
        val err =
            assertThrows<MazewallAssertionError> {
                ContentionBudgetRunner.executeWithRuntime(
                    spec = spec,
                    work = IntThrowingConsumer { },
                    runExclusive = { it() },
                    updateMode = { _, _, _ -> },
                    queryCounts = { tids ->
                        observedTids.addAll(tids)
                        tids.mapIndexed { idx, tid -> tid to (idx + 1) * 10L }.toMap()
                    },
                )
            }
        val violation = err.violations.single()
        assertEquals(ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED, violation.rule)
        val expectedPerWorker = "perWorker=[tid-${observedTids[0]}:10, tid-${observedTids[1]}:20]"
        assertTrue(violation.detail.contains(expectedPerWorker), "Expected $expectedPerWorker in ${violation.detail}")
        assertPureAscii(err.message.orEmpty())
    }

    @Test
    fun `onInspectionExpired fails closed with INSPECTION_TIMEOUT across all evaluators`() {
        val ioEval = dev.mazewall.kernelhound.internal.testing
            .IoBoundaryEvaluator(
                dev.mazewall.kernelhound.api.IoBoundarySpec
                .builder()
                .build(),
            )
        ioEval.onInspectionExpired(42L)
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, ioEval.violations().single().rule)

        val nbEval = dev.mazewall.kernelhound.internal.testing
            .NonBlockingPurityEvaluator(
                dev.mazewall.kernelhound.api.NonBlockingSpec
                .builder()
                .build(),
            )
        nbEval.onInspectionExpired(43L)
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, nbEval.violations().single().rule)

        val sink =
            object : dev.mazewall.kernelhound.internal.testing.BarrierReleaseSink {
                override fun release(notifIds: LongArray) {}

                override fun scheduleStaggered(
                    delayMillis: Long,
                    notifIds: LongArray,
                ) {}
            }
        val barrier =
            dev.mazewall.kernelhound.api.SyscallBarrier
                .builder()
                .parties(1)
                .matcher(
                    dev.mazewall.kernelhound.api.SyscallMatcher
                        .custom("always") { true },
                ).build()
        val coordinator = dev.mazewall.kernelhound.internal.testing
            .SyscallBarrierCoordinator(barrier, sink)
        coordinator.onInspectionExpired(44L)
        val err = coordinator.inspectionTimeoutExceptionOrNull()!!
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, err.violations.single().rule)
        assertTrue(
            ioEval
            .violations()
            .single()
            .detail
            .startsWith("Syscall notification 42 exceeded 5 s daemon deadline"),
        )
        assertPureAscii(err.message.orEmpty())
    }

    @Test
    fun `onInspectionExpired surfaces pure-ASCII tid syscall and nr metadata across evaluators and coordinators`() {
        val ioEval = dev.mazewall.kernelhound.internal.testing
            .IoBoundaryEvaluator(
                dev.mazewall.kernelhound.api.IoBoundarySpec
                .builder()
                .build(),
            )
        ioEval.onInspectionExpired(101L, tid = 4242, syscallNr = 42, syscallName = "connect")
        val ioViolation = ioEval.violations().single()
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, ioViolation.rule)
        assertEquals(4242, ioViolation.tid)
        assertEquals(42, ioViolation.syscallNumber)
        assertEquals("connect", ioViolation.syscallName)
        assertTrue(ioViolation.detail.contains("tid=4242, syscall=connect, nr=42"), ioViolation.detail)
        assertPureAscii(ioViolation.detail)
        val ioReport = ViolationDiagnostics.formatViolationReport(ioViolation)
        assertPureAscii(ioReport)
        assertTrue(ioReport.contains("(daemon deadline expired)"), ioReport)
        assertTrue(ioReport.contains("Syscall: connect (#42) | tid=4242"), ioReport)
        assertFalse(ioReport.contains("thread="), ioReport)
        assertFalse(ioReport.contains("AFTER scope closed"), ioReport)
        assertFalse(ioReport.contains(Thread.currentThread().name), ioReport)

        val nbEval = dev.mazewall.kernelhound.internal.testing
            .NonBlockingPurityEvaluator(
                dev.mazewall.kernelhound.api.NonBlockingSpec
                .builder()
                .build(),
            )
        nbEval.onInspectionExpired(102L, tid = 5151, syscallNr = 257, syscallName = "openat")
        val nbViolation = nbEval.violations().single()
        assertEquals(5151, nbViolation.tid)
        assertEquals(257, nbViolation.syscallNumber)
        assertEquals("openat", nbViolation.syscallName)
        assertTrue(nbViolation.detail.contains("tid=5151, syscall=openat, nr=257"), nbViolation.detail)
        assertPureAscii(nbViolation.detail)
        val nbReport = ViolationDiagnostics.formatViolationReport(nbViolation)
        assertPureAscii(nbReport)
        assertTrue(nbReport.contains("(daemon deadline expired)"), nbReport)
        assertTrue(nbReport.contains("Syscall: openat (#257) | tid=5151"), nbReport)
        assertFalse(nbReport.contains("thread="), nbReport)

        ioEval.onInspectionExpired(105L, tid = 8181, syscallNr = 999, syscallName = null)
        val unknownNrViolation = ioEval.violations().last()
        assertTrue(unknownNrViolation.detail.contains("tid=8181, nr=999"), unknownNrViolation.detail)
        assertFalse(unknownNrViolation.detail.contains("syscall=nr="), unknownNrViolation.detail)

        ioEval.onInspectionExpired(106L, tid = 8282, syscallNr = -5, syscallName = "bad\u00E9name")
        val badNrViolation = ioEval.violations().last()
        assertEquals(-1, badNrViolation.syscallNumber)
        assertPureAscii(badNrViolation.syscallName)
        assertPureAscii(badNrViolation.detail)

        val sink =
            object : dev.mazewall.kernelhound.internal.testing.BarrierReleaseSink {
                override fun release(notifIds: LongArray) {}

                override fun scheduleStaggered(
                    delayMillis: Long,
                    notifIds: LongArray,
                ) {}
            }
        val barrier =
            dev.mazewall.kernelhound.api.SyscallBarrier
                .builder()
                .parties(1)
                .matcher(
                    dev.mazewall.kernelhound.api.SyscallMatcher
                        .custom("always") { true },
                ).build()
        val barrierCoord = dev.mazewall.kernelhound.internal.testing
            .SyscallBarrierCoordinator(barrier, sink)
        barrierCoord.onInspectionExpired(103L, tid = 6161, syscallNr = 1, syscallName = "write")
        val barrierErr = barrierCoord.inspectionTimeoutExceptionOrNull()!!
        assertTrue(
            barrierErr.violations
            .single()
            .detail
            .contains("notif=103, tid=6161, syscall=write, nr=1"),
        )
        assertPureAscii(barrierErr.message.orEmpty())
        assertFalse(barrierErr.message.orEmpty().contains(Thread.currentThread().name), barrierErr.message.orEmpty())

        val fault =
            dev.mazewall.kernelhound.api.SyscallFault
                .builder()
                .matcher(
                    dev.mazewall.kernelhound.api.SyscallMatcher.on(
                        dev.mazewall.kernelhound.api.SyscallTarget
                            .AnyWrite(),
                        dev.mazewall.kernelhound.api.StackFrameFilter.Matching
                            .of("test"),
                    ),
                ).errno(dev.mazewall.kernelhound.api.FaultErrno.Standard.EIO)
                .build()
        val faultCoord = dev.mazewall.kernelhound.internal.testing
            .SyscallFaultCoordinator(fault)
        faultCoord.onInspectionExpired(104L, tid = 7171, syscallNr = 0, syscallName = "read")
        val faultErr = assertThrows<dev.mazewall.kernelhound.api.MazewallAssertionError> { faultCoord.resultOrThrow(Unit) }
        assertTrue(
            faultErr.violations
            .single()
            .detail
            .contains("notif=104, tid=7171, syscall=read, nr=0"),
        )
        assertPureAscii(faultErr.message.orEmpty())
        assertFalse(faultErr.message.orEmpty().contains(Thread.currentThread().name), faultErr.message.orEmpty())
    }

    @Test
    fun `evaluateFeatureGate includes tool routing suffix and classifies listener errnos`() {
        val err =
            assertThrows<dev.mazewall.enforcer.api.UnsupportedKernelFeatureException> {
                dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime.evaluateFeatureGate(
                    policy = dev.mazewall.kernelhound.api.OnUnsupportedPlatform.FAIL_ALWAYS,
                    isLinux = true,
                    supported = false,
                    featureMessage = "seccomp(NEW_LISTENER) failed with EBUSY (16)",
                )
            }
        assertTrue(err.message.orEmpty().contains("Alternative tools: Layer 1 ScopedProfiler"), err.message.orEmpty())
        assertTrue(
            dev.mazewall.kernelhound.internal.testing
            .isListenerUnavailableErrno(16),
        )
        assertFalse(
            dev.mazewall.kernelhound.internal.testing
            .isListenerUnavailableErrno(dev.mazewall.ffi.NativeConstants.EFAULT),
        )
    }

    private fun assertPureAscii(text: String) {
        val nonAscii = text.firstOrNull { it.code > 0x7E }
        assertTrue(nonAscii == null, "Expected pure ASCII diagnostic output, found char '${nonAscii?.code}' in:\n$text")
    }
}
