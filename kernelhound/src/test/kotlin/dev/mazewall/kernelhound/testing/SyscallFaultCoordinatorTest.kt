@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InspectedNotifHandler
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.PendingFaultCandidate
import dev.mazewall.kernelhound.internal.testing.RuntimeScopeCoordinator
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

class SyscallFaultCoordinatorTest {
    @Test
    fun `enforces skipOccurrences and maxInjections budgets deterministically`() {
        var nowNanos = 10_000_000L
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.ECONNRESET)
                .skipOccurrences(2)
                .maxInjections(2)
                .build()
        val coordinator = SyscallFaultCoordinator(fault, clockNanos = { nowNanos })

        assertFalse(coordinator.tryReserveInjection(1L, sampleCandidate("write", "fd=12")))
        assertFalse(coordinator.tryReserveInjection(2L, sampleCandidate("write", "fd=12")))

        nowNanos = 15_000_000L
        assertTrue(coordinator.tryReserveInjection(3L, sampleCandidate("write", "fd=12")))
        nowNanos = 20_000_000L
        assertTrue(coordinator.tryReserveInjection(4L, sampleCandidate("sendto", "fd=13")))
        assertFalse(coordinator.tryReserveInjection(5L, sampleCandidate("write", "fd=12")))

        coordinator.onCommit(3L, valid = true, abortedByFault = true)
        coordinator.onCommit(4L, valid = true, abortedByFault = true)

        assertFalse(coordinator.tryReserveInjection(6L, sampleCandidate("write", "fd=12")))

        val result = coordinator.resultOrThrow("ok")
        assertEquals("ok", result.value)
        assertEquals(2, result.skippedOccurrences)
        assertEquals(0, result.staleDrops)
        assertEquals(2, result.injected.size)
        assertEquals(1, result.injected[0].injectionIndex)
        assertEquals(10L, result.injected[0].elapsedMillis)
        assertEquals("ECONNRESET", result.injected[0].errno.displayName)
        assertEquals(104, result.injected[0].errno.code)
        assertEquals(2, result.injected[1].injectionIndex)
        assertEquals("sendto", result.injected[1].syscallName)
    }

    @Test
    fun `rolls back budget and increments staleDrops on CommitStale`() {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.EPIPE)
                .maxInjections(1)
                .build()
        val coordinator = SyscallFaultCoordinator(fault)

        assertTrue(coordinator.tryReserveInjection(10L, sampleCandidate("write", "fd=9")))
        assertFalse(coordinator.tryReserveInjection(11L, sampleCandidate("write", "fd=9")))

        coordinator.onCommit(10L, valid = false, abortedByFault = false)
        assertTrue(coordinator.tryReserveInjection(12L, sampleCandidate("write", "fd=9")))
        coordinator.onCommit(12L, valid = true, abortedByFault = true)

        val result = coordinator.resultOrThrow(7)
        assertEquals(7, result.value)
        assertEquals(1, result.staleDrops)
        assertEquals(1, result.injected.size)
    }

    @Test
    fun `nested losing FailWithErrno rolls back reservation without incrementing staleDrops`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness().apply { setFile(fd = 25, ino = 250L, path = "/tmp/fault-nested.dat") }
        val config = FdClassifierConfig()
        val outerFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.ECONNRESET)
                .build()
        val innerFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.ENOSPC)
                .build()
        val outerCoord = SyscallFaultCoordinator(outerFault)
        val innerCoord = SyscallFaultCoordinator(innerFault)
        val runtimeCoords = RuntimeScopeCoordinator()
        var activeHandler: InspectedNotifHandler? = null

        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                val outerHandler = SyscallFaultCoordinator.createHandler(outerFault, outerCoord, scopeId, config)
                val innerHandler = SyscallFaultCoordinator.createHandler(innerFault, innerCoord, scopeId, config)
                runtimeCoords.withActiveScope(
                    ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler = outerHandler,
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { activeHandler = it },
                ) {
                    runtimeCoords.withActiveScope(
                        ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                        forwardFutex = false,
                        resetFutexCounts = false,
                        handler = innerHandler,
                        applyMode = { _, _, _ -> },
                        drainSync = {},
                        setActiveHandler = { activeHandler = it },
                    ) {
                        NativeArena.ofConfined().use { arena ->
                            val buf = writeBytes(arena, "payload")
                            val firstDecision =
                                activeHandler!!.handle(
                                    makeCtx(20L, selfTid, Syscall.WRITE, longArrayOf(25L, buf.address(), 7L), fds.table, payloadReader),
                                )
                            assertFailErrno(FaultErrno.Standard.ECONNRESET.code, firstDecision)
                            activeHandler!!.onCommit(20L, valid = true, abortedByFault = true)

                            // Outer budget is exhausted; inner reservation was rolled back cleanly so inner now wins.
                            val secondDecision =
                                activeHandler!!.handle(
                                    makeCtx(21L, selfTid, Syscall.WRITE, longArrayOf(25L, buf.address(), 7L), fds.table, payloadReader),
                                )
                            assertFailErrno(FaultErrno.Standard.ENOSPC.code, secondDecision)
                            activeHandler!!.onCommit(21L, valid = true, abortedByFault = true)
                        }
                    }
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }

        val outerResult = outerCoord.resultOrThrow("outer")
        val innerResult = innerCoord.resultOrThrow("inner")
        assertEquals(1, outerResult.injected.size)
        assertEquals(0, outerResult.staleDrops)
        assertEquals(1, innerResult.injected.size)
        assertEquals(0, innerResult.staleDrops)
        assertEquals("ENOSPC", innerResult.injected[0].errno.displayName)
    }

    @Test
    fun `throws FaultNotTriggeredException when unmatched and propagates block exceptions unmasked`() {
        val required =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.ETIMEDOUT)
                .skipOccurrences(1)
                .build()
        val unmatched = SyscallFaultCoordinator(required)
        unmatched.recordCandidateSyscall()
        assertFalse(unmatched.tryReserveInjection(30L, sampleCandidate("write", "fd=5")))
        val ex = assertThrows<FaultNotTriggeredException> { unmatched.resultOrThrow("done") }
        assertEquals(1, ex.skippedOccurrences)
        assertEquals(0, ex.staleDrops)
        assertTrue(ex.message.orEmpty().all { ch -> ch == '\n' || ch.code in 0x20..0x7E })
        assertTrue(ex.message.orEmpty().contains("skipOccurrences=1"))

        val ioUringCoord = SyscallFaultCoordinator(required)
        ioUringCoord.recordIoUringSubmission()
        val ioUringEx = assertThrows<FaultNotTriggeredException> { ioUringCoord.resultOrThrow("done") }
        assertTrue(ioUringEx.message.orEmpty().contains("io_uring"))

        val optional =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.ETIMEDOUT)
                .requireMatched(false)
                .build()
        assertTrue(SyscallFaultCoordinator(optional).resultOrThrow("empty").injected.isEmpty())

        val blockFailure = IllegalStateException("domain failure from block")
        val runtimeCoords = RuntimeScopeCoordinator()
        val thrown =
            assertThrows<IllegalStateException> {
                val coord = SyscallFaultCoordinator(required)
                val handler = SyscallFaultCoordinator.createHandler(required, coord, scopeId = 1L, config = FdClassifierConfig())
                val value =
                    runtimeCoords.withActiveScope(
                        ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                        forwardFutex = false,
                        resetFutexCounts = false,
                        handler = handler,
                        applyMode = { _, _, _ -> },
                        drainSync = {},
                        setActiveHandler = {},
                    ) {
                        throw blockFailure
                    }
                coord.resultOrThrow(value)
            }
        assertEquals("domain failure from block", thrown.message)
    }

    @Test
    fun `nested IoBoundaryEvaluator commits FORBID violations and touchedFds without advancing roundtrips on fault`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness()
        val dbIp = byteArrayOf(127, 0, 0, 1)
        fds.setSocket(fd = 40, ino = 400L, cookie = 4000L, ip = dbIp, port = 5432)
        fds.setSocket(fd = 41, ino = 401L, cookie = 4001L, ip = null, port = 0)
        val config = FdClassifierConfig(dbPorts = setOf(5432))
        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("nested-io-fault")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .builder()
                    .trackedPorts(5432)
                    .forbidExternalTcp()
                    .build(),
                ).forbidConcurrentFdSharing()
                .captureStackTraces(false)
                .build()
        val evaluator = IoBoundaryEvaluator(ioSpec)
        val dbFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.ECONNRESET)
                .maxInjections(1)
                .build()
        val dbFaultCoord = SyscallFaultCoordinator(dbFault)
        val runtimeCoords = RuntimeScopeCoordinator()
        var activeHandler: InspectedNotifHandler? = null

        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                val ioHandler =
                    IoBoundaryEvaluator.createHandler(scopeId, config, evaluator, ioSpec, AtomicLong(System.nanoTime()), AtomicBoolean(false))
                val faultHandler = SyscallFaultCoordinator.createHandler(dbFault, dbFaultCoord, scopeId, config)
                runtimeCoords.withActiveScope(
                    TestProfilerRuntime.RULE_IO_BOUNDARY,
                    false,
                    false,
                    ioHandler,
                    { _, _, _ -> },
                    {},
                    { activeHandler = it },
                ) {
                    runtimeCoords.withActiveScope(
                        TestProfilerRuntime.RULE_IO_BOUNDARY,
                        false,
                        false,
                        faultHandler,
                        { _, _, _ -> },
                        {},
                        { activeHandler = it },
                    ) {
                        NativeArena.ofConfined().use { arena ->
                            val buf = writeBytes(arena, "SELECT 1")
                            val writeDecision =
                                activeHandler!!.handle(
                                    makeCtx(50L, selfTid, Syscall.WRITE, longArrayOf(40L, buf.address(), 8L), fds.table, payloadReader),
                                )
                            assertFailErrno(FaultErrno.Standard.ECONNRESET.code, writeDecision)
                            activeHandler!!.onCommit(50L, valid = true, abortedByFault = true)

                            // Subsequent READ after aborted WRITE must not count as a DB roundtrip.
                            activeHandler!!.handle(
                                makeCtx(51L, selfTid, Syscall.READ, longArrayOf(40L, buf.address(), 8L), fds.table, payloadReader),
                            )
                            activeHandler!!.onCommit(51L, valid = true, abortedByFault = false)
                            assertEquals(0, evaluator.totalDbRoundtrips())

                            // Normal WRITE then READ advances roundtrips to 1 with no false in-flight sharing violation.
                            assertEquals(
                                NotifDecision.Continue,
                                activeHandler!!.handle(
                                    makeCtx(52L, selfTid, Syscall.WRITE, longArrayOf(40L, buf.address(), 8L), fds.table, payloadReader),
                                ),
                            )
                            activeHandler!!.onCommit(52L, valid = true, abortedByFault = false)
                            activeHandler!!.handle(
                                makeCtx(53L, selfTid, Syscall.READ, longArrayOf(40L, buf.address(), 8L), fds.table, payloadReader),
                            )
                            activeHandler!!.onCommit(53L, valid = true, abortedByFault = false)
                            assertEquals(1, evaluator.totalDbRoundtrips())

                            // Forbidden external CONNECT aborted by fault still commits FORBID_EXTERNAL_NETWORK through activeHandler.
                            val extAddr = ipv4Sockaddr(arena, byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34), 443)
                            activeHandler!!.handle(
                                makeCtx(54L, selfTid, Syscall.CONNECT, longArrayOf(41L, extAddr.address(), 16L), fds.table, payloadReader),
                            )
                            activeHandler!!.onCommit(54L, valid = true, abortedByFault = true)
                        }
                    }
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }

        val dbMeta = ObservedFdMetadata(40, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 4000L, 1L, 400L)
        assertTrue(evaluator.isTouchedFd(dbMeta))
        assertEquals(listOf(ViolationRule.FORBID_EXTERNAL_NETWORK), evaluator.violations().map { it.rule })
        assertEquals(1, dbFaultCoord.resultOrThrow("ok").injected.size)
    }

    @Test
    fun `respects onlyWithinScopeTasks and includeUnboundThreads`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness().apply { setFile(fd = 55, ino = 550L, path = "/tmp/unbound-write.dat") }
        val config = FdClassifierConfig()
        val scopedFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.ENOSPC)
                .build()
        val unboundFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.ENOSPC)
                .includeUnboundThreads(true)
                .build()

        var scopedDecision: NotifDecision? = null
        var unboundDecision: NotifDecision? = null
        var workerFailure: Throwable? = null
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                val worker =
                    Thread
                        .ofPlatform()
                        .name("flt-unbound-1")
                        .start {
                            try {
                                val workerTid = realNative.process.gettid().value
                                NativeArena.ofConfined().use { arena ->
                                    val buf = writeBytes(arena, "abc")
                                    val ctx = makeCtx(60L, workerTid, Syscall.WRITE, longArrayOf(55L, buf.address(), 3L), fds.table, payloadReader)
                                    val scopedCoord = SyscallFaultCoordinator(scopedFault)
                                    scopedDecision =
                                        SyscallFaultCoordinator.inspectAndDecide(ctx, scopedFault, scopedCoord, scope.scopeId, config)
                                    val unboundCoord = SyscallFaultCoordinator(unboundFault)
                                    unboundDecision =
                                        SyscallFaultCoordinator.inspectAndDecide(ctx, unboundFault, unboundCoord, scope.scopeId, config)
                                }
                            } catch (t: Throwable) {
                                workerFailure = t
                            }
                        }
                worker.join(5_000L)
                assertFalse(worker.isAlive, "Unbound test worker thread did not exit")
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
        workerFailure?.let { throw it }
        assertEquals(NotifDecision.ContinueUnstaged, scopedDecision)
        assertFailErrno(FaultErrno.Standard.ENOSPC.code, unboundDecision)
    }

    @Test
    fun `ignoreJvmAndClasspathReads skips java home and classpath reads without skipping writes`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness()
        val config = FdClassifierConfig()
        val matcher = SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(this::class.java.name))
        val ignoreOn =
            SyscallFault
                .builder()
                .matcher(matcher)
                .errno(FaultErrno.Standard.EMFILE)
                .ignoreJvmAndClasspathReads(true)
                .build()
        val ignoreOff =
            SyscallFault
                .builder()
                .matcher(matcher)
                .errno(FaultErrno.Standard.EMFILE)
                .ignoreJvmAndClasspathReads(false)
                .build()
        val javaHomeModules = "${System.getProperty("java.home")}/lib/modules"
        val jarPath = "${System.getProperty("java.home")}/lib/jrt-fs.jar"

        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                NativeArena.ofConfined().use { arena ->
                    val javaHomeSeg = cString(arena, javaHomeModules)
                    val jarSeg = cString(arena, jarPath)

                    val coordOn = SyscallFaultCoordinator(ignoreOn)
                    assertEquals(
                        NotifDecision.ContinueUnstaged,
                        SyscallFaultCoordinator.inspectAndDecide(
                            makeCtx(70L, selfTid, Syscall.OPENAT, longArrayOf(-100L, javaHomeSeg.address(), 0L), fds.table, payloadReader),
                            ignoreOn,
                            coordOn,
                            scopeId,
                            config,
                        ),
                    )
                    assertEquals(
                        NotifDecision.ContinueUnstaged,
                        SyscallFaultCoordinator.inspectAndDecide(
                            makeCtx(71L, selfTid, Syscall.OPENAT, longArrayOf(-100L, jarSeg.address(), 0L), fds.table, payloadReader),
                            ignoreOn,
                            coordOn,
                            scopeId,
                            config,
                        ),
                    )
                    // Write-intent open on a classpath jar must never be skipped.
                    assertFailErrno(
                        FaultErrno.Standard.EMFILE.code,
                        SyscallFaultCoordinator.inspectAndDecide(
                            makeCtx(
                                72L,
                                selfTid,
                                Syscall.OPENAT,
                                longArrayOf(-100L, jarSeg.address(), NativeConstants.O_WRONLY.toLong()),
                                fds.table,
                                payloadReader,
                            ),
                            ignoreOn,
                            coordOn,
                            scopeId,
                            config,
                        ),
                    )
                    // With ignoreJvmAndClasspathReads = false, classpath read is faulted.
                    val coordOff = SyscallFaultCoordinator(ignoreOff)
                    assertFailErrno(
                        FaultErrno.Standard.EMFILE.code,
                        SyscallFaultCoordinator.inspectAndDecide(
                            makeCtx(73L, selfTid, Syscall.OPENAT, longArrayOf(-100L, jarSeg.address(), 0L), fds.table, payloadReader),
                            ignoreOff,
                            coordOff,
                            scopeId,
                            config,
                        ),
                    )
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `onInspectionExpired rolls back reservation and fails closed with INSPECTION_TIMEOUT`() {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432)))
                .errno(FaultErrno.Standard.EIO)
                .maxInjections(1)
                .build()
        val coordinator = SyscallFaultCoordinator(fault)
        assertTrue(coordinator.tryReserveInjection(80L, sampleCandidate("write", "fd=7")))
        coordinator.onInspectionExpired(80L)
        // Reservation rolled back so another candidate can reserve while expiry still fails closed.
        assertTrue(coordinator.tryReserveInjection(81L, sampleCandidate("write", "fd=7")))
        coordinator.onCommit(81L, valid = true, abortedByFault = true)

        val err = assertThrows<MazewallAssertionError> { coordinator.resultOrThrow("ok") }
        assertInstanceOf(MazewallAssertionError::class.java, err)
        assertEquals(listOf(ViolationRule.INSPECTION_TIMEOUT), err.violations.map { it.rule })
    }

    @Test
    fun `routes generic matchers to RULE_NON_BLOCKING and forwards socket, fsync, fdatasync in barrier`() {
        val stackOnly = SyscallMatcher.on(SyscallTarget.AnyTrapped, StackFrameFilter.Matching.of(this::class.java.name, "any"))
        val openMatcher = SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(this::class.java.name))
        val fileMatcher = SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(this::class.java.name))
        val writeMatcher = SyscallMatcher.on(SyscallTarget.SocketWrite(5432))
        assertEquals(
            TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING,
            SyscallFaultCoordinator.ruleMaskFor(stackOnly),
        )
        assertEquals(TestProfilerRuntime.RULE_IO_BOUNDARY, SyscallFaultCoordinator.ruleMaskFor(openMatcher))
        assertEquals(TestProfilerRuntime.RULE_IO_BOUNDARY, SyscallFaultCoordinator.ruleMaskFor(fileMatcher))
        assertEquals(TestProfilerRuntime.RULE_IO_BOUNDARY, SyscallFaultCoordinator.ruleMaskFor(writeMatcher))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(openMatcher, Syscall.SOCKET))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(fileMatcher, Syscall.FSYNC))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(fileMatcher, Syscall.FDATASYNC))
    }

    @Test
    fun `hardens ignoreJvmAndClasspathReads against shared-write mmap, anon mmap, traversal, and fake so names`() {
        val javaHomeModules = "${System.getProperty("java.home")}/lib/modules"
        val mapShared = 0x1
        val mapPrivate = 0x2
        val mapAnon = 0x20
        val protRead = 0x1
        val protWrite = 0x2
        val roMeta = ObservedFdMetadata(10, FdKind.REGULAR_FILE_CLASSPATH, false, javaHomeModules, null, 0L, 1L, 10L)

        assertTrue(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, roMeta, javaHomeModules, mapPrivate, protRead, isMmap = true))
        assertFalse(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, roMeta, javaHomeModules, mapShared, protRead or protWrite, isMmap = true))
        assertFalse(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, null, mapAnon, protRead or protWrite, isMmap = true))
        assertFalse(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, "${System.getProperty("java.home")}/../../etc/passwd"))
        assertFalse(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, "/tmp/users.so.bak"))
        assertFalse(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, "/opt/app/dir.so.1/secret.dat"))
        assertTrue(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, "/lib/x86_64-linux-gnu/libc.so.6"))
        assertTrue(SyscallFaultCoordinator.isIgnoredJvmOrClasspathRead(false, null, "/usr/lib/libcustom.so"))
    }

    @Test
    fun `handles zero-copy missing outFdMeta, fsync, fdatasync, and socket openFromStack accurately`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness().apply { setFile(fd = 60, ino = 600L, path = "/tmp/zc-source.dat") }
        val config = FdClassifierConfig()
        val fileFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.ENOSPC)
                .maxInjections(4)
                .build()
        val openFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(this::class.java.name)))
                .errno(FaultErrno.Standard.EMFILE)
                .maxInjections(2)
                .build()

        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                val fileCoord = SyscallFaultCoordinator(fileFault)
                // sendfile(out_fd=99 [missing], in_fd=60 [regular file]): must NOT fall back to inFdMeta.
                val sendfileCtx = makeCtx(90L, selfTid, Syscall.SENDFILE, longArrayOf(99L, 60L, 0L, 8L), fds.table, payloadReader)
                assertEquals(NotifDecision.ContinueUnstaged, SyscallFaultCoordinator.inspectAndDecide(sendfileCtx, fileFault, fileCoord, scopeId, config))
                // copy_file_range(in_fd=60, ..., out_fd=99 [missing]): must NOT fall back to inFdMeta.
                val cfrCtx = makeCtx(91L, selfTid, Syscall.COPY_FILE_RANGE, longArrayOf(60L, 0L, 99L, 0L, 8L, 0L), fds.table, payloadReader)
                assertEquals(NotifDecision.ContinueUnstaged, SyscallFaultCoordinator.inspectAndDecide(cfrCtx, fileFault, fileCoord, scopeId, config))
                // fsync and fdatasync on regular file fd=60 match fileWriteFromStack.
                val fsyncCtx = makeCtx(92L, selfTid, Syscall.FSYNC, longArrayOf(60L), fds.table, payloadReader)
                assertFailErrno(FaultErrno.Standard.ENOSPC.code, SyscallFaultCoordinator.inspectAndDecide(fsyncCtx, fileFault, fileCoord, scopeId, config))
                val fdatasyncCtx = makeCtx(93L, selfTid, Syscall.FDATASYNC, longArrayOf(60L), fds.table, payloadReader)
                assertFailErrno(FaultErrno.Standard.ENOSPC.code, SyscallFaultCoordinator.inspectAndDecide(fdatasyncCtx, fileFault, fileCoord, scopeId, config))
                // socket(AF_INET, SOCK_STREAM, 0) matches openFromStack.
                val openCoord = SyscallFaultCoordinator(openFault)
                val sockCtx = makeCtx(94L, selfTid, Syscall.SOCKET, longArrayOf(2L, 1L, 0L), fds.table, payloadReader)
                assertFailErrno(FaultErrno.Standard.EMFILE.code, SyscallFaultCoordinator.inspectAndDecide(sockCtx, openFault, openCoord, scopeId, config))
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `sanitizes non-ASCII fields in FaultNotTriggeredException and FaultInjectionArrival toString`() {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "hi\u00e9")))
                .errno(FaultErrno.Standard.EIO)
                .build()
        val coord = SyscallFaultCoordinator(fault)
        coord.recordNearMiss("path=/tmp/\u00e9\u0007bad", "com.acme.Foo\u00e9.bar(Foo.kt:1)")
        val ex = assertThrows<FaultNotTriggeredException> { coord.resultOrThrow("ok") }
        assertTrue(ex.message.orEmpty().all { ch -> ch == '\n' || ch.code in 0x20..0x7E })
        val arrival = FaultInjectionArrival(1, 2L, 3, "w\u00e9", false, "write", FaultErrno.Standard.EIO, "p=\u00e9", "f\u00e9")
        assertTrue(arrival.toString().all { ch -> ch.code in 0x20..0x7E })
    }

    private fun assertFailErrno(
        expectedErrno: Int,
        actual: NotifDecision?,
    ) {
        val fail = assertInstanceOf(NotifDecision.FailWithErrno::class.java, actual)
        assertEquals(expectedErrno, fail.errno)
    }

    private fun sampleCandidate(
        syscallName: String,
        target: String,
    ): PendingFaultCandidate =
        PendingFaultCandidate(
            tid = 100,
            threadName = "worker-1",
            isVirtualThread = false,
            syscallName = syscallName,
            target = target,
            matchedFrame = "com.acme.Repo.save(Repo.kt:12)",
        )

    private fun makeCtx(
        notifId: Long,
        tid: Int,
        syscall: Syscall,
        args: LongArray,
        fdTable: FdDescriptorTable,
        payloadReader: PayloadMemoryReader,
    ): InspectedNotifContext =
        InspectedNotifContext(
            notifId = notifId,
            tid = tid,
            syscall = syscall,
            syscallNumber = syscall.numberFor(Arch.current()),
            args = args.copyOf(6),
            native = LinuxNative.snapshot(),
            fdTable = fdTable,
            payloadReader = payloadReader,
        )

    private fun writeBytes(
        arena: NativeArena,
        text: String,
    ): ManagedSegment {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        return arena.allocate(bytes.size.toLong(), 1L).also { ManagedSegment.copy(bytes, 0, it, 0L, bytes.size) }
    }

    private fun cString(
        arena: NativeArena,
        text: String,
    ): ManagedSegment {
        val bytes = (text + '\u0000').toByteArray(StandardCharsets.UTF_8)
        return arena.allocate(bytes.size.toLong(), 1L).also { ManagedSegment.copy(bytes, 0, it, 0L, bytes.size) }
    }

    private fun ipv4Sockaddr(
        arena: NativeArena,
        ip: ByteArray,
        port: Int,
    ): ManagedSegment =
        arena.allocate(16L, 4L).also { seg ->
            seg.writeShort(0L, NativeConstants.AF_INET.toShort())
            seg.writeShort(2L, java.lang.Short.reverseBytes(port.toShort()))
            ManagedSegment.copy(ip, 0, seg, 4L, 4)
        }

    private class FaultTestFdHarness {
        private data class FdEntry(
            val mode: Int,
            val ino: Long,
            val cookie: Long,
            val ip: ByteArray?,
            val port: Int,
            val link: String,
        )

        private val entries = HashMap<Int, FdEntry>()
        private val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val out = ByteArray(128)
                    val copyLen = out.size.coerceAtMost(path.byteSize().toInt())
                    ManagedSegment.copy(path, 0L, out, 0, copyLen)
                    val nul = out.indexOf(0.toByte()).let { if (it < 0) out.size else it }
                    val fd = String(out, 0, nul, StandardCharsets.UTF_8).removePrefix("/proc/self/fd/").toIntOrNull()
                    val linkBytes = entries[fd]?.link?.toByteArray(StandardCharsets.UTF_8)
                    return if (linkBytes == null) {
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    } else {
                        val len = linkBytes.size.coerceAtMost(bufsiz.toInt())
                        ManagedSegment.copy(linkBytes, 0, buf, 0L, len)
                        LinuxNative.SyscallResult.Success(len.toLong())
                    }
                }
            }
        private val engine = MockNativeEngine(fileSystem = fs)
        val table = FdDescriptorTable(engine, fdDirProvider = { entries.keys.map(Int::toString).toTypedArray() })

        init {
            fs.onFstat = { fd, buf ->
                val e = entries[fd.value]
                if (e == null) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                } else {
                    buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
                    buf.writeLong(Layouts.STAT_INO_OFFSET, e.ino)
                    buf.writeInt(Layouts.STAT_MODE_OFFSET, e.mode)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
            engine.onFcntl = { _, _, _ -> LinuxNative.SyscallResult.Success(NativeConstants.O_NONBLOCK) }
            engine.networking.onGetsockopt = { fd, level, optname, optval, optlen ->
                val e = entries[fd.value]
                if (e == null || level != NativeConstants.SOL_SOCKET) {
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
                } else {
                    when (optname) {
                        NativeConstants.SO_COOKIE -> {
                            optval.writeLong(0L, e.cookie)
                            optlen.writeInt(0L, Long.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        NativeConstants.SO_DOMAIN -> {
                            optval.writeInt(0L, NativeConstants.AF_INET)
                            optlen.writeInt(0L, Int.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        NativeConstants.SO_TYPE -> {
                            optval.writeInt(0L, NativeConstants.SOCK_STREAM)
                            optlen.writeInt(0L, Int.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
                    }
                }
            }
            engine.networking.onGetpeername = { fd, addr, addrlen ->
                val e = entries[fd.value]
                val ip = e?.ip
                if (ip == null) {
                    LinuxNative.SyscallResult.Error(ENOTCONN, -1L)
                } else {
                    addr.writeShort(0L, NativeConstants.AF_INET.toShort())
                    addr.writeShort(2L, java.lang.Short.reverseBytes(e.port.toShort()))
                    ManagedSegment.copy(ip, 0, addr, 4L, 4)
                    addrlen.writeInt(0L, 16)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }

        fun setSocket(
            fd: Int,
            ino: Long,
            cookie: Long,
            ip: ByteArray?,
            port: Int,
        ) {
            entries[fd] = FdEntry(NativeConstants.S_IFSOCK or 0x1FF, ino, cookie, ip, port, "socket:[$ino]")
        }

        fun setFile(
            fd: Int,
            ino: Long,
            path: String,
        ) {
            entries[fd] = FdEntry(NativeConstants.S_IFREG or 0x1A4, ino, 0L, null, 0, path)
        }

        private companion object {
            const val ENOTCONN = 107
        }
    }

    @Test
    fun `unanimous AmbiguousPool injects with matchedFrame while mixed pool and short-circuit miss fail closed`() {
        val matchingStack = listOf(StackTraceElement("com.acme.FfmWriter", "writePipe", "FfmWriter.java", 42))
        val nonMatchingStack = listOf(StackTraceElement("com.other.Reader", "readPipe", "Reader.java", 19))
        val c1 = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pipe-queue-0").unstarted {}, matchingStack)
        val c2 = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pipe-queue-1").unstarted {}, matchingStack)
        val cOther = dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
            .ResolvedUnregisteredThread(Thread.ofPlatform().name("ffm-pipe-queue-2").unstarted {}, nonMatchingStack)

        val pipeMeta = ObservedFdMetadata(9, FdKind.OTHER, false, "pipe:[123]", null, 0L, 1L, 123L)
        val stdioMeta = ObservedFdMetadata(1, FdKind.OTHER, false, "pipe:[124]", null, 0L, 1L, 124L)
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(nonStdioOnly = true), StackFrameFilter.Matching.of("com.acme.FfmWriter")))
                .errno(FaultErrno.Standard.EPIPE)
                .includeUnboundThreads(true)
                .build()
        val fds = FaultTestFdHarness()
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(LinuxNative.snapshot()))
        val ctx = makeCtx(99L, 42, Syscall.WRITE, longArrayOf(9L, 0L, 0L), fds.table, payloadReader)
        val initialCorr =
            dev.mazewall.kernelhound.internal.testing
                .TaskCorrelation(1L, -1L, "ffm-pipe-queue-", false, false, emptyList(), "ffm-pipe-queue-")

        // 1. Unanimous match injects EPIPE, extracts matchedFrame from candidate, and formats pool label.
        val unanimousCorr =
            dev.mazewall.kernelhound.internal.testing.TaskCorrelation(
                1L,
                -1L,
                "ffm-pipe-queue-",
                false,
                false,
                emptyList(),
                "ffm-pipe-queue-",
                ambiguousPoolCandidates = listOf(c1, c2),
            )
        val coordOk = SyscallFaultCoordinator(fault)
        var cached: dev.mazewall.kernelhound.internal.testing.TaskCorrelation? = null
        val matchCtxOk =
            dev.mazewall.kernelhound.api.SyscallMatchContext("write", true, pipeMeta, null, "", false) {
                cached = unanimousCorr
                unanimousCorr.stackTrace
            }
        val decisionOk =
            SyscallFaultCoordinator.evaluateMatchForTest(ctx, fault, coordOk, initialCorr, pipeMeta, null, null, matchCtxOk, { cached }) {
                cached ?: initialCorr
            }
        assertFailErrno(FaultErrno.Standard.EPIPE.code, decisionOk)
        coordOk.onCommit(99L, valid = true, abortedByFault = true)
        val injected = coordOk.resultOrThrow(Unit).injected.single()
        assertEquals("ffm-pipe-queue-* (pool=2)", injected.threadName)
        assertEquals("com.acme.FfmWriter.writePipe(FfmWriter.java:42)", injected.matchedFrame)

        // 2. Mixed pool fails closed with ContinueUnstaged.
        val mixedCorr =
            dev.mazewall.kernelhound.internal.testing.TaskCorrelation(
                1L,
                -1L,
                "ffm-pipe-queue-",
                false,
                false,
                emptyList(),
                "ffm-pipe-queue-",
                ambiguousPoolCandidates = listOf(c1, cOther),
            )
        val coordMixed = SyscallFaultCoordinator(fault)
        var cachedMixed: dev.mazewall.kernelhound.internal.testing.TaskCorrelation? = null
        val matchCtxMixed =
            dev.mazewall.kernelhound.api.SyscallMatchContext("write", true, pipeMeta, null, "", false) {
                cachedMixed = mixedCorr
                mixedCorr.stackTrace
            }
        val decisionMixed =
            SyscallFaultCoordinator.evaluateMatchForTest(ctx, fault, coordMixed, initialCorr, pipeMeta, null, null, matchCtxMixed, { cachedMixed }) {
                cachedMixed ?: initialCorr
            }
        assertEquals(NotifDecision.ContinueUnstaged, decisionMixed)

        // 3. Non-stack predicate short-circuits (fd=1) without invoking stack capture or unanimous pool fallback.
        val coordShort = SyscallFaultCoordinator(fault)
        var stackRequested = false
        val matchCtxShort =
            dev.mazewall.kernelhound.api.SyscallMatchContext("write", true, stdioMeta, null, "", false) {
                stackRequested = true
                unanimousCorr.stackTrace
            }
        val decisionShort =
            SyscallFaultCoordinator.evaluateMatchForTest(ctx, fault, coordShort, initialCorr, stdioMeta, null, null, matchCtxShort, { null }) {
                initialCorr
            }
        assertEquals(NotifDecision.ContinueUnstaged, decisionShort)
        assertFalse(stackRequested)
    }

    @Test
    fun `FaultNotTriggeredException emits dotless classNamePrefix hint only when prefix has no dot and near-misses exist`() {
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FaultTestFdHarness().apply { setFile(fd = 77, ino = 770L, path = "/tmp/dotless-hint.bin") }
        val config = FdClassifierConfig()

        fun runNearMiss(prefix: String): String {
            val fault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(prefix)))
                    .errno(FaultErrno.Standard.EIO)
                    .build()
            val coord = SyscallFaultCoordinator(fault)
            ActiveTaskRegistry.runInScope { scopeId ->
                NativeArena.ofConfined().use { arena ->
                    val buf = writeBytes(arena, "payload")
                    SyscallFaultCoordinator.inspectAndDecide(
                        makeCtx(101L, selfTid, Syscall.WRITE, longArrayOf(77L, buf.address(), 7L), fds.table, payloadReader),
                        fault,
                        coord,
                        scopeId,
                        config,
                    )
                }
            }
            val ex = org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.kernelhound.api.FaultNotTriggeredException::class.java) {
                coord.resultOrThrow(Unit)
            }
            return ex.message.orEmpty()
        }

        try {
            val dotlessMsg = runNearMiss("Compressor")
            assertTrue(dotlessMsg.contains("has no package qualifier ('.')"), dotlessMsg)
            assertTrue(dotlessMsg.contains("Class<?> overload"), dotlessMsg)

            val qualifiedMsg = runNearMiss("com.example.Compressor")
            assertFalse(qualifiedMsg.contains("has no package qualifier ('.')"), qualifiedMsg)

            val zeroMissFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of("Compressor")))
                    .errno(FaultErrno.Standard.EIO)
                    .build()
            val zeroMissCoord = SyscallFaultCoordinator(zeroMissFault)
            val zeroMissEx =
                org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.kernelhound.api.FaultNotTriggeredException::class.java) {
                    zeroMissCoord.resultOrThrow(Unit)
                }
            assertFalse(zeroMissEx.message.orEmpty().contains("has no package qualifier ('.')"), zeroMissEx.message)
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }
}
