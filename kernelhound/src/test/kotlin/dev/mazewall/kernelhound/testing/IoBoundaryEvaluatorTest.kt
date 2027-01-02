@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.kernelhound.api.CallAttribution
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.IoUringActivityKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.api.SocketIdentity
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.DescriptorKey
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class IoBoundaryEvaluatorTest {
    @Test
    fun `counts WRITE_TO_READ DB roundtrips and distinguishes VirtualThread carrier migration from concurrent FD sharing`() {
        val spec =
            IoBoundarySpec
                .builder()
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = setOf(5432)),
                ).forbidConcurrentFdSharing(true)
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
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt55Carrier1))
        evaluator.evaluateSyscall(obs(Syscall.WRITEV, dbMeta, vt55Carrier1))
        evaluator.evaluateSyscall(obs(Syscall.READ, dbMeta, vt55Carrier2))
        evaluator.evaluateSyscall(obs(Syscall.SENDTO, dbMeta, vt55Carrier2))
        evaluator.evaluateSyscall(obs(Syscall.RECVFROM, dbMeta, vt55Carrier1))
        assertEquals(2, evaluator.totalDbRoundtrips())
        assertTrue(evaluator.violations().isEmpty())

        // Distinct logical thread 56 touching same DB_SOCKET cookie => CONCURRENT_FD_SHARING
        val vt56 = correlation(logicalId = 56L, isVirtual = true, osName = "ForkJoinPool-3-")
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt56))
        assertTrue(evaluator.violations().any { it.rule == ViolationRule.CONCURRENT_FD_SHARING })

        // Overlapping inFlight == 2 on same DB_SOCKET cookie => CONCURRENT_FD_SHARING
        val overlapEval = IoBoundaryEvaluator(spec)
        overlapEval.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt55Carrier1, concurrentInFlight = 2))
        assertTrue(overlapEval.violations().any { it.rule == ViolationRule.CONCURRENT_FD_SHARING })
    }

    @Test
    fun `detects external network, DNS, disk IO respecting classpath ignore, orphans, byte budget, and FD leaks`() {
        val spec =
            IoBoundarySpec
                .builder()
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                        .builder()
                        .trackedPorts(5432)
                        .forbidExternalTcp()
                        .forbidDns()
                        .build(),
                ).diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).forbidOrphanedAsyncIo(true)
                .forbidFdLeaks(true)
                .maxDbBytesTransferred(100L)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val main = correlation(logicalId = 10L, isVirtual = false, osName = "worker-1", scopeId = 7L)

        // Classpath JAR read is ignored
        val jarMeta = ObservedFdMetadata(20, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 20L)
        evaluator.evaluateSyscall(obs(Syscall.READ, jarMeta, main))
        assertTrue(evaluator.violations().isEmpty())

        // External connect
        val extMeta = ObservedFdMetadata(21, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("93.184.216.34", 443), 21L, 1L, 21L)
        evaluator.evaluateSyscall(obs(Syscall.CONNECT, extMeta, main))

        // DNS socket + /etc/resolv.conf
        evaluator.evaluateSyscall(obs(Syscall.OPENAT, null, main, pathOperand = "/etc/resolv.conf"))

        // Disk write to temp file after scope close (orphan!)
        val tempMeta = ObservedFdMetadata(22, FdKind.REGULAR_FILE_TEMP, false, "/tmp/leak.bin", null, 0L, 1L, 22L)
        evaluator.evaluateSyscall(obs(Syscall.WRITE, tempMeta, main, afterScopeClose = true, isAffiliated = true))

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
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = setOf(5432)),
                ).forbidConcurrentFdSharing(true)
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
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt1, notifId = 1L))
        evaluator.onCommit(1L, valid = false)
        evaluator.evaluateSyscall(obs(Syscall.READ, dbMeta, vt1, notifId = 2L))
        evaluator.onCommit(2L, valid = false)
        assertEquals(0, evaluator.totalDbRoundtrips())
        assertTrue(!evaluator.isTouchedFd(dbMeta))

        // Because vt1 was rolled back, vt2 becomes the valid owner with zero CONCURRENT_FD_SHARING.
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt2, notifId = 3L))
        evaluator.onCommit(3L, valid = true)
        evaluator.evaluateSyscall(obs(Syscall.READ, dbMeta, vt2, notifId = 4L))
        evaluator.onCommit(4L, valid = true)
        assertEquals(1, evaluator.totalDbRoundtrips())
        assertTrue(evaluator.isTouchedFd(dbMeta))
        assertTrue(evaluator.violations().isEmpty())

        // Stale post-close event from unrelated thread before vt2 commit must not trigger orphan on stale fd.
        val freshEval = IoBoundaryEvaluator(spec)
        freshEval.evaluateSyscall(obs(Syscall.WRITE, dbMeta, vt1, notifId = 5L))
        freshEval.onCommit(5L, valid = false)
        freshEval.evaluateSyscall(obs(Syscall.WRITE, dbMeta, unrelated, afterScopeClose = true, isAffiliated = false, notifId = 6L))
        freshEval.onCommit(6L, valid = true)
        assertTrue(freshEval.violations().isEmpty())
    }

    @Test
    fun `shouldReadConnectTarget includes CONNECT, SENDTO, and SENDMSG`() {
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(Syscall.CONNECT))
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(Syscall.SENDTO))
        assertTrue(IoBoundaryEvaluator.shouldReadConnectTarget(Syscall.SENDMSG))
        assertTrue(!IoBoundaryEvaluator.shouldReadConnectTarget(Syscall.READ))
    }

    @Test
    fun `DiskPolicy models Unrestricted and Forbidden with ignoreClasspathJars cleanly`() {
        val disabled =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Unrestricted(),
                ).build()
        assertTrue(disabled.diskPolicy is dev.mazewall.kernelhound.api.DiskPolicy.Unrestricted)

        val strict =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = false),
                ).build()
        val strictDisk = strict.diskPolicy as dev.mazewall.kernelhound.api.DiskPolicy.Forbidden
        assertTrue(!strictDisk.ignoreClasspathJars)
    }

    @Test
    fun `KernelHound wrap propagates scopeId across executor tasks and IoBoundarySpec validates budgets`() {
        dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
            .clearForTest()
        val observedScope = java.util.concurrent.atomic
            .AtomicLong(-1L)
        val wrapped =
            dev.mazewall.kernelhound.api.KernelHound.wrap(
                java.util.concurrent.Executor { it.run() },
                scopeId = 42L,
            )
        wrapped.execute {
            observedScope.set(
                dev.mazewall.kernelhound.api.KernelHound
                .currentScopeId(),
            )
        }
        assertEquals(42L, observedScope.get())
        assertEquals(
            0L,
            dev.mazewall.kernelhound.api.KernelHound
            .currentScopeId(),
        )

        dev.mazewall.kernelhound.api.KernelHound
            .enterTask(77L)
            .use {
                assertEquals(
                    77L,
                    dev.mazewall.kernelhound.api.KernelHound
                    .currentScopeId(),
                )
            }
        assertEquals(
            0L,
            dev.mazewall.kernelhound.api.KernelHound
            .currentScopeId(),
        )

        val built =
            IoBoundarySpec
                .builder()
                .scopeName("full-builder")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy.unrestricted(
                        trackedPorts = setOf(5432, 3306),
                        trackedUnixPrefixes = setOf("/var/run/postgresql/"),
                    ),
                ).orphanWindow(java.time.Duration.ofMillis(25L))
                .onUnsupportedPlatform(dev.mazewall.kernelhound.api.OnUnsupportedPlatform.FAIL_ALWAYS)
                .maxDbRoundtrips(3)
                .maxDbBytesTransferred(1024L)
                .captureStackTraces(false)
                .build()
        assertEquals("full-builder", built.scopeName)
        assertEquals(setOf(5432, 3306), built.networkPolicy.trackedPorts)
        assertEquals(setOf("/var/run/postgresql/"), built.networkPolicy.trackedUnixPrefixes)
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
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = dbPorts),
                ).maxDbBytesTransferred(1024L)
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

    @Test
    fun `computeOffsetMillis uses closeNanos for true post-close delta and falls back to startNanos when closeNanos is unset`() {
        val start = AtomicLong(1_000_000_000L)
        val close = AtomicLong(1_250_000_000L)
        val inScopeNow = 1_042_500_000L
        val afterCloseNow = 1_265_000_000L

        assertEquals(42.5, IoBoundaryEvaluator.computeOffsetMillis(start, close, afterClose = false, nowNanos = inScopeNow), 0.001)
        assertEquals(15.0, IoBoundaryEvaluator.computeOffsetMillis(start, close, afterClose = true, nowNanos = afterCloseNow), 0.001)
        assertEquals(
            265.0,
            IoBoundaryEvaluator.computeOffsetMillis(start, AtomicLong(0L), afterClose = true, nowNanos = afterCloseNow),
            0.001,
        )
        assertEquals(
            0.0,
            IoBoundaryEvaluator.computeOffsetMillis(AtomicLong(0L), AtomicLong(0L), afterClose = false, nowNanos = inScopeNow),
            0.001,
        )
    }

    @Test
    fun `includes thread names in CONCURRENT_FD_SHARING and resolved FD target in ORPHANED_ASYNC_IO details`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("tx-diag")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = setOf(5432)),
                ).forbidConcurrentFdSharing(true)
                .forbidOrphanedAsyncIo(true)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val dbMeta =
            ObservedFdMetadata(
                fd = 31,
                kind = FdKind.DB_SOCKET,
                nonBlocking = true,
                path = null,
                peer = NetworkEndpoint("127.0.0.1", 5432),
                soCookie = 0x303L,
                device = 1L,
                inode = 31L,
            )
        val fileMeta =
            ObservedFdMetadata(
                fd = 32,
                kind = FdKind.REGULAR_FILE_TEMP,
                nonBlocking = false,
                path = "/tmp/orphan-write.log",
                peer = null,
                soCookie = 0L,
                device = 1L,
                inode = 32L,
            )

        val owner =
            TaskCorrelation(
                scopeId = 1L,
                logicalThreadId = 201L,
                threadName = "checkout-vt-1",
                isVirtual = true,
                isTaskActive = true,
                stackTrace = emptyList(),
                osThreadName = "ForkJoinPool-1-",
            )
        val intruder =
            TaskCorrelation(
                scopeId = 1L,
                logicalThreadId = 202L,
                threadName = "audit-vt-2",
                isVirtual = true,
                isTaskActive = true,
                stackTrace = emptyList(),
                osThreadName = "ForkJoinPool-2-",
            )

        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, owner, notifId = 10L))
        evaluator.onCommit(10L, valid = true)
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, intruder, notifId = 11L))
        evaluator.onCommit(11L, valid = true)

        val sharing = evaluator.violations().first { it.rule == ViolationRule.CONCURRENT_FD_SHARING }
        assertTrue(sharing.detail.contains("'checkout-vt-1' (id=201)"), sharing.detail)
        assertTrue(sharing.detail.contains("'audit-vt-2' (id=202)"), sharing.detail)

        // Post-close orphan I/O on socket reports peer=... and on file reports path=...
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta, owner, afterScopeClose = true, isAffiliated = true))
        evaluator.evaluateSyscall(obs(Syscall.WRITE, fileMeta, owner, afterScopeClose = true, isAffiliated = true))
        val orphans = evaluator.violations().filter { it.rule == ViolationRule.ORPHANED_ASYNC_IO }
        assertEquals(2, orphans.size)
        assertTrue(orphans[0].detail.contains("peer=127.0.0.1:5432"), orphans[0].detail)
        assertTrue(orphans[1].detail.contains("path=/tmp/orphan-write.log"), orphans[1].detail)
    }

    @Test
    fun `wraps Layer 1 ScopedProfiler begin and end calls inside InternalSnapshotGuard cleanly including nested guard safety`() {
        val currentThreadId = Thread.currentThread().threadId()
        assertFalse(InternalSnapshotGuard.isActive(currentThreadId))

        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("nested-layer1")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = setOf(5432)),
                ).maxDbBytesTransferred(1024L)
                .build()
        val guardActiveDuringBegin = AtomicBoolean(false)
        val guardActiveDuringEnd = AtomicBoolean(false)
        val fakeHandle =
            object : ScopeHandle {
                override fun end(): ScopedBillOfBehavior {
                    guardActiveDuringEnd.set(InternalSnapshotGuard.isActive(currentThreadId))
                    return ScopedBillOfBehavior(
                        scopeName = "nested-layer1",
                        effects =
                            listOf(
                                SbobEffect.TcpTransfer(
                                    remoteHost = "127.0.0.1",
                                    remotePort = 5432,
                                    bytesDelta = 64L,
                                    socketKey = SocketIdentity(1L, 1L),
                                    attribution = CallAttribution.NativeOrUnmatched,
                                ),
                            ),
                    )
                }

                override fun abort() {
                    // No-op test handle.
                }
            }

        val handle =
            IoBoundaryEvaluator.openLayer1HandleIfNeeded(
                spec = spec,
                gate = { true },
                begin = {
                    guardActiveDuringBegin.set(InternalSnapshotGuard.isActive(currentThreadId))
                    fakeHandle
                },
            )
        assertTrue(guardActiveDuringBegin.get(), "Expected InternalSnapshotGuard active during Layer 1 begin()")
        assertFalse(InternalSnapshotGuard.isActive(currentThreadId), "Guard must clear after begin()")

        val accounting = IoBoundaryEvaluator.finishTcpScope(handle, spec.networkPolicy.trackedPorts)
        assertTrue(guardActiveDuringEnd.get(), "Expected InternalSnapshotGuard active during Layer 1 end()")
        assertEquals(64L, accounting.bytesDelta)
        assertFalse(InternalSnapshotGuard.isActive(currentThreadId), "Guard must clear after end()")

        // Nested guard stays active for outer guard even if inner end() throws.
        val throwingHandle =
            object : ScopeHandle {
                override fun end(): ScopedBillOfBehavior = throw IllegalStateException("end-boom")

                override fun abort() {
                    // No-op test handle.
                }
            }
        InternalSnapshotGuard.guarded {
            assertTrue(InternalSnapshotGuard.isActive(currentThreadId))
            assertThrows<IllegalStateException> {
                IoBoundaryEvaluator.finishTcpScope(throwingHandle, spec.networkPolicy.trackedPorts)
            }
            assertTrue(InternalSnapshotGuard.isActive(currentThreadId), "Outer guard must remain active after inner throw")
        }
        assertFalse(InternalSnapshotGuard.isActive(currentThreadId), "Guard must clear after outer block exits")
    }

    @Test
    fun `ignoreClasspathJars permits read-only and stat on REGULAR_FILE_CLASSPATH but still forbids writes and unlinks`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("cp-readonly")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).build()
        val evaluator = IoBoundaryEvaluator(spec)
        val corr = correlation(logicalId = 301L, isVirtual = false, osName = "worker-cp")
        val cpMeta =
            ObservedFdMetadata(
                fd = 25,
                kind = FdKind.REGULAR_FILE_CLASSPATH,
                nonBlocking = false,
                peer = null,
                path = "/app/target/classes/templates/index.html",
                soCookie = 0L,
                device = 1L,
                inode = 25L,
            )

        val demoJarPath = "${System.getProperty("java.home")}/lib/jrt-fs.jar"
        // Read-only / stat syscalls on REGULAR_FILE_CLASSPATH are ignored when ignoreClasspathJars = true.
        evaluator.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.FSTATAT,
                syscallNumber = 262,
                fdMeta = null,
                pathOperand = demoJarPath,
                correlation = corr,
                offsetMillis = 1.0,
                afterScopeClose = false,
                eventMeta = IoEventMeta(hasPathWriteIntent = false),
            ),
        )
        evaluator.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = demoJarPath,
                correlation = corr,
                offsetMillis = 2.0,
                afterScopeClose = false,
                eventMeta = IoEventMeta(hasPathWriteIntent = false),
            ),
        )
        evaluator.evaluateSyscall(obs(Syscall.READ, cpMeta, corr))
        assertTrue(evaluator.violations().isEmpty(), "Expected read-only classpath access to pass: ${evaluator.violations()}")

        // Write-like syscalls (open-for-write, write, fsync, unlink) on REGULAR_FILE_CLASSPATH MUST still fail!
        evaluator.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = "/app/lib/demo.jar",
                correlation = corr,
                offsetMillis = 3.0,
                afterScopeClose = false,
                eventMeta = IoEventMeta(hasPathWriteIntent = true),
            ),
        )
        evaluator.evaluateSyscall(obs(Syscall.WRITE, cpMeta, corr))
        evaluator.evaluateSyscall(obs(Syscall.FSYNC, cpMeta, corr))
        evaluator.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.UNLINKAT,
                syscallNumber = 263,
                fdMeta = null,
                pathOperand = "/app/lib/demo.jar",
                correlation = corr,
                offsetMillis = 4.0,
                afterScopeClose = false,
            ),
        )
        val diskViolations = evaluator.violations().filter { it.rule == ViolationRule.FORBID_DISK_IO }
        assertEquals(4, diskViolations.size, "Expected all 4 write/unlink operations on classpath to be flagged: $diskViolations")
    }

    @Test
    fun `accountTcpBill formats vanished socket cookie in unsigned hex`() {
        val bill =
            ScopedBillOfBehavior(
                scopeName = "vanished-hex",
                effects =
                    listOf(
                        SbobEffect.VanishedSocket("127.0.0.1", 5432, SocketIdentity(0x12abL, 42L)),
                    ),
            )
        val accounting = IoBoundaryEvaluator.accountTcpBill(bill, setOf(5432))
        assertEquals(1, accounting.unmeasurableReasons.size)
        assertTrue(accounting.unmeasurableReasons.single().contains("cookie=0x12ab,"), accounting.unmeasurableReasons.single())
    }

    @Test
    fun `PATH_DISK_SYSCALLS with null pathOperand fail closed as FORBID_DISK_IO and ORPHANED_ASYNC_IO under ignoreClasspathJars`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("null-path-fail-closed")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).forbidOrphanedAsyncIo(true)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val corr = correlation(logicalId = 401L, isVirtual = false, osName = "worker-null")

        for (sc in listOf(Syscall.OPENAT, Syscall.OPENAT2, Syscall.STATX)) {
            evaluator.evaluateSyscall(obs(sc, null, corr, pathOperand = null))
        }
        val diskViolations = evaluator.violations().filter { it.rule == ViolationRule.FORBID_DISK_IO }
        assertEquals(3, diskViolations.size, "Expected all null-path disk syscalls to fail closed: $diskViolations")

        evaluator.evaluateSyscall(obs(Syscall.OPENAT, null, corr, pathOperand = null, afterScopeClose = true))
        val orphanViolations = evaluator.violations().filter { it.rule == ViolationRule.ORPHANED_ASYNC_IO }
        assertEquals(1, orphanViolations.size, "Expected post-close null-path OPENAT to fail closed as orphan")
    }

    @Test
    fun `unknown open flags and unreadable openat2 open_how fail closed on REGULAR_FILE_CLASSPATH under ignoreClasspathJars`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val selfTid = native.process.gettid().value
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val arch = Arch.current()
        val fdTable = FdDescriptorTable(native)
        val config = FdClassifierConfig()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("openat2-fail-closed")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).captureStackTraces(false)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())

        try {
            NativeArena.ofConfined().use { arena ->
                val jarPathBytes = "${System.getProperty("java.home")}/lib/jrt-fs.jar\u0000".toByteArray(StandardCharsets.UTF_8)
                val jarPathSeg = arena.allocate(jarPathBytes.size.toLong())
                ManagedSegment.copy(jarPathBytes, 0, jarPathSeg, 0L, jarPathBytes.size)
                val openHowReadOnly =
                    arena.allocate(Layouts.OPEN_HOW_SIZE, 8L).also { it.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, 0L) }
                val openHowUnknownBit =
                    arena.allocate(Layouts.OPEN_HOW_SIZE, 8L).also { it.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, 1L shl 30) }

                with(arena) {
                    val tid = Tid(selfTid)
                    val unreadableArgs = longArrayOf(-100L, 0L, 0L, Layouts.OPEN_HOW_SIZE)
                    val unknownBitArgs = longArrayOf(-100L, 0L, openHowUnknownBit.address(), Layouts.OPEN_HOW_SIZE)
                    val readOnlyArgs = longArrayOf(-100L, 0L, openHowReadOnly.address(), Layouts.OPEN_HOW_SIZE)
                    // Strict positive hasPathWriteIntent remains false for unreadable openat2 (barrier safety).
                    assertFalse(reader.hasPathWriteIntent(tid, Syscall.OPENAT2, unreadableArgs, arch))
                    // Fail-closed hasFailClosedPathWriteIntent flags unreadable openat2, unknown bit, and O_ACCMODE=3.
                    assertTrue(reader.hasFailClosedPathWriteIntent(tid, Syscall.OPENAT2, unreadableArgs, arch))
                    assertTrue(reader.hasFailClosedPathWriteIntent(tid, Syscall.OPENAT2, unknownBitArgs, arch))
                    assertFalse(reader.hasFailClosedPathWriteIntent(tid, Syscall.OPENAT2, readOnlyArgs, arch))
                    assertTrue(reader.hasFailClosedPathWriteIntent(tid, Syscall.OPENAT, longArrayOf(-100L, 0L, 3L), arch))
                    val openUnknownArgs = longArrayOf(-100L, 0L, 1L shl 30)
                    assertTrue(reader.hasFailClosedPathWriteIntent(tid, Syscall.OPENAT, openUnknownArgs, arch))
                }

                ActiveTaskRegistry.openScope().use { scope ->
                    val runInspect: (Long, Syscall, LongArray) -> Unit = { id, sc, args ->
                        val ctx = InspectedNotifContext(id, selfTid, sc, sc.numberFor(arch), args, native, fdTable, reader)
                        IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, config, evaluator, spec, startNanos, afterClose = false)
                        evaluator.onCommit(id, valid = true)
                    }
                    // Valid read-only OPENAT2 on classpath JAR passes.
                    runInspect(
                        1L,
                        Syscall.OPENAT2,
                        longArrayOf(-100L, jarPathSeg.address(), openHowReadOnly.address(), Layouts.OPEN_HOW_SIZE),
                    )
                    assertTrue(evaluator.violations().isEmpty())

                    // Unreadable OPENAT2, unknown flag bit on OPENAT2, and O_ACCMODE=3 on OPENAT all fail closed.
                    runInspect(2L, Syscall.OPENAT2, longArrayOf(-100L, jarPathSeg.address(), 0L, Layouts.OPEN_HOW_SIZE))
                    runInspect(
                        3L,
                        Syscall.OPENAT2,
                        longArrayOf(-100L, jarPathSeg.address(), openHowUnknownBit.address(), Layouts.OPEN_HOW_SIZE),
                    )
                    runInspect(4L, Syscall.OPENAT, longArrayOf(-100L, jarPathSeg.address(), 3L))
                    assertEquals(3, evaluator.violations().count { it.rule == ViolationRule.FORBID_DISK_IO })
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `external child execve suppresses unregistered JVM stack resolution`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val arch = Arch.current()
        val fdTable = FdDescriptorTable(native)
        val config = FdClassifierConfig()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("external-child-exec")
                .descendantPolicy(dev.mazewall.kernelhound.api.DescendantPolicy.ForbidExec)
                .captureStackTraces(true)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                // Int.MAX_VALUE does not exist under /proc/self/task, so isExternalChildProcess returns true.
                val ctx = InspectedNotifContext(99L, Int.MAX_VALUE, Syscall.EXECVE, Syscall.EXECVE.numberFor(arch), longArrayOf(0L, 0L, 0L), native, fdTable, reader)
                IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, config, evaluator, spec, startNanos, afterClose = false)
                evaluator.onCommit(99L, valid = true)
            }
            val violations = evaluator.violations().filter { it.rule == ViolationRule.FORBID_PROCESS_EXEC }
            assertEquals(1, violations.size, "Expected FORBID_PROCESS_EXEC for external child execve: ${evaluator.violations()}")
            assertTrue(violations.single().stackTrace.isEmpty(), "Expected empty stack trace for external child execve, got: ${violations.single().stackTrace}")
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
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
        syscall: Syscall,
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
