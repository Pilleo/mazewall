@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.profiler.api.CallAttribution
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.IoUringActivityKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopedBillOfBehavior
import io.mazewall.profiler.api.SocketIdentity
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.internal.testing.DescriptorKey
import io.mazewall.profiler.internal.testing.IoBoundaryEvaluator
import io.mazewall.profiler.internal.testing.IoEventMeta
import io.mazewall.profiler.internal.testing.IoSyscallObservation
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import io.mazewall.profiler.internal.testing.TaskCorrelation
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IoBoundaryEvaluatorTest {
    @Test
    fun `counts WRITE_TO_READ DB roundtrips and distinguishes VirtualThread carrier migration from concurrent FD sharing`() {
        val spec =
            IoBoundarySpec
                .builder()
                .dbPorts(setOf(5432))
                .forbidConcurrentFdSharing(true)
                .maxDbRoundtrips(2)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val dbMeta =
            ObservedFdMetadata(
                fd = 15,
                kind = FdKind.DB_SOCKET,
                nonBlocking = true,
                path = null,
                peer = NetworkEndpoint("127.0.0.1", 5432),
                soCookie = 0x101L,
                device = 1L,
                inode = 10L,
            )

        val vt55Carrier1 = correlation(logicalId = 55L, isVirtual = true, osName = "ForkJoinPool-1-")
        val vt55Carrier2 = correlation(logicalId = 55L, isVirtual = true, osName = "ForkJoinPool-2-")
        // WRITE -> WRITE -> READ -> WRITE -> READ = 2 roundtrips across carrier migration (0 sharing violations!)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt55Carrier1))
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITEV, dbMeta, vt55Carrier1))
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.READ, dbMeta, vt55Carrier2))
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.SENDTO, dbMeta, vt55Carrier2))
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.RECVFROM, dbMeta, vt55Carrier1))
        assertEquals(2, evaluator.totalDbRoundtrips())
        assertTrue(evaluator.violations().isEmpty())

        // Distinct logical thread 56 touching same DB_SOCKET cookie => CONCURRENT_FD_SHARING
        val vt56 = correlation(logicalId = 56L, isVirtual = true, osName = "ForkJoinPool-3-")
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt56))
        assertTrue(evaluator.violations().any { it.rule == ViolationRule.CONCURRENT_FD_SHARING })

        // Overlapping inFlight == 2 on same DB_SOCKET cookie => CONCURRENT_FD_SHARING
        val overlapEval = IoBoundaryEvaluator(spec)
        overlapEval.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt55Carrier1, concurrentInFlight = 2))
        assertTrue(overlapEval.violations().any { it.rule == ViolationRule.CONCURRENT_FD_SHARING })
    }

    @Test
    fun `detects external network, DNS, disk IO respecting classpath ignore, orphans, byte budget, and FD leaks`() {
        val spec =
            IoBoundarySpec
                .builder()
                .dbPorts(setOf(5432))
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidDiskIo(ignoreClasspathJars = true)
                .forbidOrphanedAsyncIo(true)
                .forbidFdLeaks(true)
                .maxDbBytesTransferred(100L)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val main = correlation(logicalId = 10L, isVirtual = false, osName = "worker-1", scopeId = 7L)

        // Classpath JAR read is ignored
        val jarMeta = ObservedFdMetadata(20, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 20L)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.READ, jarMeta, main))
        assertTrue(evaluator.violations().isEmpty())

        // External connect
        val extMeta = ObservedFdMetadata(21, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("93.184.216.34", 443), 21L, 1L, 21L)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.CONNECT, extMeta, main))

        // DNS socket + /etc/resolv.conf
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.OPENAT, null, main, pathOperand = "/etc/resolv.conf"))

        // Disk write to temp file after scope close (orphan!)
        val tempMeta = ObservedFdMetadata(22, FdKind.REGULAR_FILE_TEMP, false, "/tmp/leak.bin", null, 0L, 1L, 22L)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITE, tempMeta, main, afterScopeClose = true, isAffiliated = true))

        // Byte budget + FD leak
        val beforeFds = setOf(DescriptorKey(3, 1L, 3L, "/dev/null"))
        val afterFds = beforeFds + DescriptorKey(22, 1L, 22L, "/tmp/leak.bin")
        evaluator.finalizeScope(tcpBytesDelta = 256L, beforeDescriptors = beforeFds, afterDescriptors = afterFds)

        val rules = evaluator.violations().map { it.rule }.toSet()
        assertTrue(ViolationRule.FORBID_EXTERNAL_NETWORK in rules)
        assertTrue(ViolationRule.FORBID_DNS_LOOKUP in rules)
        assertTrue(ViolationRule.ORPHANED_ASYNC_IO in rules)
        assertTrue(ViolationRule.MAX_DB_BYTES_EXCEEDED in rules)
        assertTrue(ViolationRule.FD_LEAK_DETECTED in rules)
    }

    @Test
    fun `onCommit false discards staged DB roundtrips, ownerLogicalThreadId, and touchedFds`() {
        val spec =
            IoBoundarySpec
                .builder()
                .dbPorts(setOf(5432))
                .forbidConcurrentFdSharing(true)
                .forbidOrphanedAsyncIo(true)
                .maxDbRoundtrips(1)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val dbMeta =
            ObservedFdMetadata(
                fd = 18,
                kind = FdKind.DB_SOCKET,
                nonBlocking = true,
                path = null,
                peer = NetworkEndpoint("127.0.0.1", 5432),
                soCookie = 0x202L,
                device = 1L,
                inode = 18L,
            )
        val vt1 = correlation(logicalId = 101L, isVirtual = true, osName = "ForkJoinPool-1-")
        val vt2 = correlation(logicalId = 102L, isVirtual = true, osName = "ForkJoinPool-2-")
        val unrelated = correlation(logicalId = 999L, isVirtual = false, osName = "other", scopeId = 99L)

        // Interrupted WRITE and READ on vt1 must roll back completely on onCommit(valid = false).
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt1, notifId = 1L))
        evaluator.onCommit(1L, valid = false)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.READ, dbMeta, vt1, notifId = 2L))
        evaluator.onCommit(2L, valid = false)
        assertEquals(0, evaluator.totalDbRoundtrips())
        assertTrue(!evaluator.isTouchedFd(dbMeta))

        // Because vt1 was rolled back, vt2 becomes the valid owner with zero CONCURRENT_FD_SHARING.
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt2, notifId = 3L))
        evaluator.onCommit(3L, valid = true)
        evaluator.evaluateSyscall(obs(ObservedTestSyscall.READ, dbMeta, vt2, notifId = 4L))
        evaluator.onCommit(4L, valid = true)
        assertEquals(1, evaluator.totalDbRoundtrips())
        assertTrue(evaluator.isTouchedFd(dbMeta))
        assertTrue(evaluator.violations().isEmpty())

        // Stale post-close event from unrelated thread before vt2 commit must not trigger orphan on stale fd.
        val freshEval = IoBoundaryEvaluator(spec)
        freshEval.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, vt1, notifId = 5L))
        freshEval.onCommit(5L, valid = false)
        freshEval.evaluateSyscall(obs(ObservedTestSyscall.WRITE, dbMeta, unrelated, afterScopeClose = true, isAffiliated = false, notifId = 6L))
        freshEval.onCommit(6L, valid = true)
        assertTrue(freshEval.violations().isEmpty())
    }

    @Test
    fun `shouldReadConnectTarget includes CONNECT, SENDTO, and SENDMSG`() {
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(ObservedTestSyscall.CONNECT))
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(ObservedTestSyscall.SENDTO))
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(ObservedTestSyscall.SENDMSG))
        assertTrue(!IoBoundaryEvaluator.shouldReadConnectTarget(ObservedTestSyscall.READ))
    }

    @Test
    fun `forbidDiskIo toggles on and off cleanly while ignoreClasspathJars stays independently configurable`() {
        val disabled =
            IoBoundarySpec
                .builder()
                .forbidDiskIo()
                .forbidDiskIo(false)
                .build()
        assertTrue(!disabled.forbidDiskIo)

        val strict = IoBoundarySpec.builder().forbidDiskIo(enabled = true, ignoreClasspathJars = false).build()
        assertTrue(strict.forbidDiskIo)
        assertTrue(!strict.ignoreClasspathJars)

        val toggledJar =
            IoBoundarySpec
                .builder()
                .forbidDiskIo()
                .ignoreClasspathJars(false)
                .build()
        assertTrue(toggledJar.forbidDiskIo)
        assertTrue(!toggledJar.ignoreClasspathJars)
    }

    @Test
    fun `TestProfiler wrap propagates scopeId across executor tasks and IoBoundarySpec validates budgets`() {
        io.mazewall.profiler.internal.testing.ActiveTaskRegistry
            .clearForTest()
        val observedScope = java.util.concurrent.atomic
            .AtomicLong(-1L)
        val wrapped =
            io.mazewall.profiler.api.TestProfiler.wrap(
                java.util.concurrent.Executor { it.run() },
                scopeId = 42L,
            )
        wrapped.execute {
            observedScope.set(
                io.mazewall.profiler.api.TestProfiler
                .currentScopeId(),
            )
        }
        assertEquals(42L, observedScope.get())
        assertEquals(
            0L,
            io.mazewall.profiler.api.TestProfiler
            .currentScopeId(),
        )

        io.mazewall.profiler.api.TestProfiler
            .enterTask(77L)
            .use {
                assertEquals(
                    77L,
                    io.mazewall.profiler.api.TestProfiler
                    .currentScopeId(),
                )
            }
        assertEquals(
            0L,
            io.mazewall.profiler.api.TestProfiler
            .currentScopeId(),
        )

        val built =
            IoBoundarySpec
                .builder()
                .scopeName("full-builder")
                .dbPorts(5432, 3306)
                .dbUnixPrefixes(listOf("/var/run/postgresql/"))
                .orphanWindow(java.time.Duration.ofMillis(25L))
                .onUnsupportedPlatform(io.mazewall.profiler.api.OnUnsupportedPlatform.FAIL_ALWAYS)
                .maxDbRoundtrips(3)
                .maxDbBytesTransferred(1024L)
                .captureStackTraces(false)
                .build()
        assertEquals("full-builder", built.scopeName)
        assertEquals(setOf(5432, 3306), built.dbPorts)
        assertEquals(setOf("/var/run/postgresql/"), built.dbUnixPrefixes)
        assertEquals(3, built.maxDbRoundtrips)
        assertEquals(1024L, built.maxDbBytesTransferred)
        assertTrue(!built.captureStackTraces)
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { IoBoundarySpec.builder().orphanWindow(java.time.Duration.ofMillis(-1L)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { IoBoundarySpec.builder().maxDbRoundtrips(-1) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { IoBoundarySpec.builder().maxDbBytesTransferred(-1L) }
    }

    @Test
    fun `maxDbBytesTransferred fails closed on DB-matching VanishedSocket and any IoUringActivity while summing matching TcpTransfer bytes`() {
        val dbPorts = setOf(5432)
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("byte-budget-fail-closed")
                .dbPorts(dbPorts)
                .maxDbBytesTransferred(1024L)
                .build()

        // 1. DB-matching VanishedSocket with 0 TcpTransfer bytes must fail closed with MAX_DB_BYTES_EXCEEDED.
        val vanishedDbBill =
            ScopedBillOfBehavior(
                scopeName = "vanished-db",
                effects =
                    listOf(
                        SbobEffect.VanishedSocket("127.0.0.1", 5432, SocketIdentity(11L, 101L)),
                        SbobEffect.TcpTransfer("127.0.0.1", 8080, 9999L, SocketIdentity(12L, 102L), CallAttribution.NativeOrUnmatched),
                    ),
            )
        val vanishedAccounting = IoBoundaryEvaluator.accountTcpBill(vanishedDbBill, dbPorts)
        assertEquals(0L, vanishedAccounting.bytesDelta)
        assertEquals(1, vanishedAccounting.unmeasurableReasons.size)
        val vanishedEval = IoBoundaryEvaluator(spec)
        vanishedEval.finalizeScope(vanishedAccounting.bytesDelta, emptySet(), emptySet(), vanishedAccounting.unmeasurableReasons)
        val vanishedViolation = vanishedEval.violations().single()
        assertEquals(ViolationRule.MAX_DB_BYTES_EXCEEDED, vanishedViolation.rule)
        assertTrue(vanishedViolation.detail.contains("vanished mid-scope"))

        // 2. Non-DB VanishedSocket is ignored when dbPorts is scoped, while matching TcpTransfer is summed.
        val nonDbVanishedBill =
            ScopedBillOfBehavior(
                scopeName = "non-db-vanished",
                effects =
                    listOf(
                        SbobEffect.VanishedSocket("127.0.0.1", 8080, SocketIdentity(13L, 103L)),
                        SbobEffect.TcpTransfer("127.0.0.1", 5432, 256L, SocketIdentity(14L, 104L), CallAttribution.NativeOrUnmatched),
                    ),
            )
        val nonDbAccounting = IoBoundaryEvaluator.accountTcpBill(nonDbVanishedBill, dbPorts)
        assertEquals(256L, nonDbAccounting.bytesDelta)
        assertTrue(nonDbAccounting.unmeasurableReasons.isEmpty())
        val okEval = IoBoundaryEvaluator(spec)
        okEval.finalizeScope(nonDbAccounting.bytesDelta, emptySet(), emptySet(), nonDbAccounting.unmeasurableReasons)
        assertTrue(okEval.violations().isEmpty())

        // 3. Any IoUringActivity fails closed regardless of dbPorts.
        val uringBill =
            ScopedBillOfBehavior(
                scopeName = "uring",
                effects = listOf(SbobEffect.IoUringActivity(fd = 9, kind = IoUringActivityKind.PRE_EXISTING_FD)),
            )
        val uringAccounting = IoBoundaryEvaluator.accountTcpBill(uringBill, dbPorts)
        assertEquals(0L, uringAccounting.bytesDelta)
        assertEquals(1, uringAccounting.unmeasurableReasons.size)
        val uringEval = IoBoundaryEvaluator(spec)
        uringEval.finalizeScope(uringAccounting.bytesDelta, emptySet(), emptySet(), uringAccounting.unmeasurableReasons)
        val uringViolation = uringEval.violations().single()
        assertEquals(ViolationRule.MAX_DB_BYTES_EXCEEDED, uringViolation.rule)
        assertTrue(uringViolation.detail.contains("io_uring"))

        // 4. Empty dbPorts treats any VanishedSocket as DB-matching (fail-closed).
        val anyPortAccounting = IoBoundaryEvaluator.accountTcpBill(nonDbVanishedBill, emptySet())
        assertEquals(256L, anyPortAccounting.bytesDelta)
        assertEquals(1, anyPortAccounting.unmeasurableReasons.size)
    }

    private fun correlation(
        logicalId: Long,
        isVirtual: Boolean,
        osName: String,
        scopeId: Long = 1L,
    ): TaskCorrelation =
        TaskCorrelation(
            scopeId = scopeId,
            logicalThreadId = logicalId,
            threadName = "t-$logicalId",
            isVirtual = isVirtual,
            isTaskActive = true,
            stackTrace = listOf(StackTraceElement("com.example.Svc", "run", "Svc.kt", 42)),
            osThreadName = osName,
        )

    private fun obs(
        syscall: ObservedTestSyscall,
        fdMeta: ObservedFdMetadata?,
        corr: TaskCorrelation,
        pathOperand: String? = null,
        afterScopeClose: Boolean = false,
        concurrentInFlight: Int = 1,
        isAffiliated: Boolean = true,
        notifId: Long = 0L,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 1,
            fdMeta = fdMeta,
            pathOperand = pathOperand,
            correlation = corr,
            offsetMillis = 12.5,
            afterScopeClose = afterScopeClose,
            concurrentInFlight = concurrentInFlight,
            isScopeAffiliated = isAffiliated,
            eventMeta = IoEventMeta(tid = 1, notifId = notifId),
        )
}
