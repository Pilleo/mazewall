@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveRuntimeScopeHandle
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InspectedNotifHandler
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoBoundarySession
import dev.mazewall.kernelhound.internal.testing.IoBoundarySessionHooks
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.RuntimeScopeCoordinator
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Duration
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class IoBoundaryHandleAndReadPrefixesTest {
    @AfterEach
    fun tearDown() {
        ActiveTaskRegistry.clearForTest()
    }

    @Test
    fun `allowReadOnlyPathPrefixes exempts read-only open, stat, read, and PROT_READ mmap under prefix while still flagging writes, unlink, rename, and MAP_SHARED PROT_WRITE mmap`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("ro-prefix")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                    .unrestricted(trackedPorts = setOf(5432)),
                ).diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf("/opt/refdata"),
                        ignoreClasspathJars = true,
                    ),
                ).build()
        assertEquals(setOf("/opt/refdata"), (spec.diskPolicy as dev.mazewall.kernelhound.api.DiskPolicy.Forbidden).allowedReadOnlyPathPrefixes)

        val evaluator = IoBoundaryEvaluator(spec)
        val worker = TaskCorrelation(1L, 10L, "worker", false, true, emptyList(), "worker")
        val refFileMeta = ObservedFdMetadata(11, FdKind.REGULAR_FILE_APP, false, "/opt/refdata/catalog.bin", null, 0L, 1L, 11L)

        // Read-only path opens, stats, FD reads, and non-shared-write mmap under prefix are exempted.
        evaluator.evaluateSyscall(obs(Syscall.OPEN, null, worker, pathOperand = "/opt/refdata/a.txt", writeIntent = false))
        evaluator.evaluateSyscall(obs(Syscall.OPENAT, null, worker, pathOperand = "/opt/refdata/sub/b.txt", writeIntent = false))
        evaluator.evaluateSyscall(obs(Syscall.OPENAT2, null, worker, pathOperand = "/opt/refdata/c.txt", writeIntent = false))
        evaluator.evaluateSyscall(obs(Syscall.STATX, null, worker, pathOperand = "/opt/refdata/d.txt"))
        evaluator.evaluateSyscall(obs(Syscall.FSTATAT, null, worker, pathOperand = "/opt/refdata/e.txt"))
        evaluator.evaluateSyscall(obs(Syscall.READ, refFileMeta, worker))
        evaluator.evaluateSyscall(obs(Syscall.PREAD64, refFileMeta, worker))
        evaluator.evaluateSyscall(obs(Syscall.READV, refFileMeta, worker))
        evaluator.evaluateSyscall(obs(Syscall.MMAP, refFileMeta, worker, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ))
        evaluator.evaluateSyscall(obs(Syscall.MMAP, refFileMeta, worker, mmapFlags = MAP_SHARED, mmapProt = PROT_READ))
        evaluator.evaluateSyscall(obs(Syscall.MMAP, refFileMeta, worker, mmapFlags = MAP_PRIVATE, mmapProt = PROT_WRITE))
        assertTrue(evaluator.violations().isEmpty(), "Expected zero violations for read-only access under prefix: ${evaluator.violations()}")

        // Sibling prefix (/opt/refdata2) and traversal (/opt/refdata/../secret) must NOT be exempted.
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.OPENAT, null, worker, pathOperand = "/opt/refdata2/secret.txt"))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.OPENAT, null, worker, pathOperand = "/opt/refdata/../secret.txt"))
        assertFlagged(
            spec,
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            obs(
                Syscall.MMAP,
                ObservedFdMetadata(12, FdKind.REGULAR_FILE_APP, false, "/opt/refdata2/a.bin", null, 0L, 1L, 12L),
                worker,
                mmapFlags = MAP_PRIVATE,
                mmapProt = PROT_READ,
            ),
        )

        // Write-intent opens, mutations, FD writes, durability calls, and MAP_SHARED|PROT_WRITE mmap must fail closed.
        val writePathCases =
            listOf(
                obs(Syscall.OPENAT, null, worker, pathOperand = "/opt/refdata/a.txt", writeIntent = true),
                obs(Syscall.CREAT, null, worker, pathOperand = "/opt/refdata/new.txt"),
                obs(Syscall.UNLINK, null, worker, pathOperand = "/opt/refdata/a.txt"),
                obs(Syscall.UNLINKAT, null, worker, pathOperand = "/opt/refdata/a.txt"),
                obs(Syscall.RENAME, null, worker, pathOperand = "/opt/refdata/a.txt", secondaryPath = "/tmp/out.txt"),
                obs(Syscall.RENAMEAT, null, worker, pathOperand = "/tmp/in.txt", secondaryPath = "/opt/refdata/dst.txt"),
                obs(Syscall.RENAMEAT2, null, worker, pathOperand = "/opt/refdata/a.txt", secondaryPath = "/opt/refdata/b.txt"),
                obs(Syscall.MKDIR, null, worker, pathOperand = "/opt/refdata/dir"),
                obs(Syscall.MKDIRAT, null, worker, pathOperand = "/opt/refdata/dir"),
                obs(Syscall.RMDIR, null, worker, pathOperand = "/opt/refdata/dir"),
                obs(Syscall.TRUNCATE, null, worker, pathOperand = "/opt/refdata/a.txt"),
            )
        for (caseObs in writePathCases) {
            assertFlagged(spec, ViolationRule.FORBID_DISK_IO, caseObs)
        }

        val writeFdCases =
            listOf(
                Syscall.WRITE,
                Syscall.WRITEV,
                Syscall.PWRITE64,
                Syscall.FSYNC,
                Syscall.FDATASYNC,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
            )
        for (syscall in writeFdCases) {
            assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(syscall, refFileMeta, worker))
        }

        assertFlagged(
            spec,
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            obs(Syscall.MMAP, refFileMeta, worker, mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE),
        )
        assertFlagged(
            spec,
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            obs(Syscall.MMAP, refFileMeta, worker, mmapFlags = MAP_SHARED, mmapProt = PROT_WRITE),
        )

        // Zero-copy dual-FD: read role (inFd) under prefix is exempt, write role (outFd) under prefix fails closed.
        val dbMeta = ObservedFdMetadata(13, FdKind.DB_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 5432), 0x55L, 1L, 13L)
        val sendfileEval = IoBoundaryEvaluator(spec)
        sendfileEval.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.SENDFILE,
                syscallNumber = 0,
                fdMeta = dbMeta,
                pathOperand = null,
                correlation = worker,
                offsetMillis = 1.0,
                afterScopeClose = false,
                isScopeAffiliated = true,
                eventMeta =
                    IoEventMeta(
                        tid = 100,
                        zeroCopyFds =
                            dev.mazewall.kernelhound.internal.testing
                                .ZeroCopyFdMetadata(inFdMeta = refFileMeta, outFdMeta = dbMeta),
                    ),
            ),
        )
        assertTrue(
            sendfileEval.violations().none { it.rule == ViolationRule.FORBID_DISK_IO },
            "Expected sendfile read-role inFd under prefix to be exempted: ${sendfileEval.violations()}",
        )

        val copyEval = IoBoundaryEvaluator(spec)
        val outsideMeta = ObservedFdMetadata(14, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 14L)
        copyEval.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.COPY_FILE_RANGE,
                syscallNumber = 0,
                fdMeta = refFileMeta,
                pathOperand = null,
                correlation = worker,
                offsetMillis = 1.0,
                afterScopeClose = false,
                isScopeAffiliated = true,
                eventMeta =
                    IoEventMeta(
                        tid = 100,
                        zeroCopyFds =
                            dev.mazewall.kernelhound.internal.testing
                                .ZeroCopyFdMetadata(inFdMeta = outsideMeta, outFdMeta = refFileMeta),
                    ),
            ),
        )
        assertTrue(
            copyEval.violations().any { it.rule == ViolationRule.FORBID_DISK_IO },
            "Expected copy_file_range write-role outFd under prefix to fail closed: ${copyEval.violations()}",
        )
    }

    @Test
    fun `allowReadOnlyPathPrefixes rejects blank, NUL, relative, dot, dot-dot traversal segments, and bare root slash`() {
        val invalid =
            listOf(
                "",
                "   ",
                "/opt\u0000/refdata",
                "opt/refdata",
                "./refdata",
                "/opt/./refdata",
                "/opt/../etc",
                "/opt/..",
                "/",
                "///",
            )
        for (bad in invalid) {
            assertThrows<IllegalArgumentException>("Expected rejection for '$bad'") {
                dev.mazewall.kernelhound.api.DiskPolicy
                    .forbidden(setOf(bad))
            }
        }

        val normalized =
            dev.mazewall.kernelhound.api.DiskPolicy.forbidden(
                setOf("/opt/refdata/", "/opt//configs///", "/opt/.hidden", "/opt/v1.0"),
            )
        assertEquals(
            setOf("/opt/refdata", "/opt/configs", "/opt/.hidden", "/opt/v1.0"),
            normalized.allowedReadOnlyPathPrefixes,
        )
        assertTrue(
            IoBoundarySpec
                .builder()
                .build()
                .diskPolicy is dev.mazewall.kernelhound.api.DiskPolicy.Unrestricted,
        )
    }

    @Test
    fun `isUnderDirectoryRoot rejects repeated bare roots and normalizes internal redundant slashes`() {
        assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/", listOf("//")))
        assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/etc/foo", listOf("//")))
        assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/etc/foo", listOf("///")))
        assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/etc/foo", listOf("/etc//")))
        assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/etc", listOf("/etc//")))
        assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/etc2/foo", listOf("/etc//")))
        assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/etc/ssl/cert.pem", listOf("/etc//ssl//")))
    }

    @Test
    fun `beginIoBoundary enforces strict opener-thread LIFO ordering without corrupting stack on out-of-order end`() {
        val harness = SessionHarness()
        val spec1 =
            IoBoundarySpec
                .builder()
                .scopeName("outer")
                .orphanWindow(Duration.ZERO)
                .build()
        val spec2 =
            IoBoundarySpec
                .builder()
                .scopeName("inner")
                .orphanWindow(Duration.ZERO)
                .build()

        val h1 = IoBoundarySession.begin(spec1, harness.hooks)
        val h2 = IoBoundarySession.begin(spec2, harness.hooks)
        assertFalse(h1.isSkipped)
        assertFalse(h2.isSkipped)
        assertEquals(h2.scopeId, KernelHound.currentScopeId())

        // resetToIdle() must fail closed while an IoBoundaryHandle is open.
        assertThrows<IllegalStateException> {
            harness.coordinator.resetToIdle(
                applyMode = { _, _, _ -> },
                drainSync = {},
                setActiveHandler = { harness.activeHandler.set(it) },
                clearFdTable = {},
            )
        }

        // Out-of-order end() and abort() on h1 must fail without popping h2 or changing handle state.
        assertThrows<IllegalStateException> { h1.end() }
        assertThrows<IllegalStateException> { h1.abort() }
        assertEquals(h2.scopeId, KernelHound.currentScopeId())

        // Wrong-thread end() and abort() on h2 must fail without corrupting the stack.
        val wrongThreadEndFailure = AtomicReference<Throwable?>()
        val wrongThreadAbortFailure = AtomicReference<Throwable?>()
        val otherThread =
            Thread.ofPlatform().start {
                try {
                    h2.end()
                } catch (t: Throwable) {
                    wrongThreadEndFailure.set(t)
                }
                try {
                    h2.abort()
                } catch (t: Throwable) {
                    wrongThreadAbortFailure.set(t)
                }
            }
        otherThread.join(5_000L)
        assertFalse(otherThread.isAlive, "Expected off-thread helper to terminate cleanly")
        assertTrue(wrongThreadEndFailure.get() is IllegalStateException)
        assertTrue(wrongThreadAbortFailure.get() is IllegalStateException)
        assertEquals(h2.scopeId, KernelHound.currentScopeId())

        // Proper LIFO close succeeds and restores h1 then idle.
        h2.end()
        assertEquals(h1.scopeId, KernelHound.currentScopeId())
        h1.end()
        assertEquals(0L, KernelHound.currentScopeId())
        assertEquals(2, harness.drainCount.get())
        harness.coordinator.resetToIdle(
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { harness.activeHandler.set(it) },
            clearFdTable = {},
        )

        // Double end() throws; abort()/close() after end() are no-ops.
        assertThrows<IllegalStateException> { h1.end() }
        h1.abort()
        h1.close()

        // end() after abort() throws; repeated abort()/close() are no-ops.
        val h3 = IoBoundarySession.begin(spec1, harness.hooks)
        h3.abort()
        assertEquals(0L, KernelHound.currentScopeId())
        assertThrows<IllegalStateException> { h3.end() }
        h3.abort()
        h3.close()
    }

    @Test
    fun `beginIoBoundary propagates KernelHound wrap executor tasks via currentScopeId`() {
        val harness = SessionHarness()
        val preWrappedPool = KernelHound.wrap(Executors.newSingleThreadExecutor())
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("async-wrap")
                .orphanWindow(Duration.ZERO)
                .build()
        try {
            val handle = IoBoundarySession.begin(spec, harness.hooks)
            try {
                assertTrue(handle.scopeId > 0L)
                assertEquals(handle.scopeId, KernelHound.currentScopeId())
                val workerLogicalId = AtomicLong(-1L)
                val observedScopeFromPreWrapped =
                    preWrappedPool
                        .submit<Long> {
                            workerLogicalId.set(Thread.currentThread().threadId())
                            KernelHound.currentScopeId()
                        }.get(5L, TimeUnit.SECONDS)
                assertEquals(handle.scopeId, observedScopeFromPreWrapped)
                assertTrue(ActiveTaskRegistry.isScopeAffiliated(handle.scopeId, workerLogicalId.get()))

                val innerWrapped = KernelHound.wrap(preWrappedPool)
                val observedFromInner = innerWrapped.submit<Long> { KernelHound.currentScopeId() }.get(5L, TimeUnit.SECONDS)
                assertEquals(handle.scopeId, observedFromInner)
                handle.end()
            } finally {
                handle.abort()
            }
            assertEquals(0L, KernelHound.currentScopeId())
        } finally {
            preWrappedPool.close()
        }
    }

    @Test
    fun `beginIoBoundary close after exception aborts cleanly without masking primary failure and is idempotent after end`() {
        val harness = SessionHarness()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("exception-safety")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(),
                ).orphanWindow(Duration.ZERO)
                .build()

        // Idempotent close() after end() in try-with-resources.
        IoBoundarySession.begin(spec, harness.hooks).use { handle ->
            handle.end()
        }
        assertEquals(0L, KernelHound.currentScopeId())

        // close() after block exception aborts cleanly without throwing MazewallAssertionError or masking primary failure.
        val primary = IllegalArgumentException("test body boom")
        val thrown =
            assertThrows<IllegalArgumentException> {
                IoBoundarySession.begin(spec, harness.hooks).use { handle ->
                    harness.simulateLeak.set(1)
                    assertTrue(handle.scopeId > 0L)
                    throw primary
                }
            }
        harness.simulateLeak.set(0)
        assertSame(primary, thrown)
        assertEquals(0L, KernelHound.currentScopeId())

        // Secondary cleanup failure during abort() chains via Throwable.addSuppressed without losing primary cleanup failure.
        val closeScopeError = IllegalStateException("closeScope boom")
        val layer1AbortError = IllegalStateException("layer1 abort boom")
        val failingHarness =
            SessionHarness(
                closeFailure = closeScopeError,
                layer1AbortFailure = layer1AbortError,
            )
        val byteSpec =
            IoBoundarySpec
                .builder()
                .scopeName("suppressed-chain")
                .maxDbBytesTransferred(1024L)
                .orphanWindow(Duration.ZERO)
                .build()
        val handle = IoBoundarySession.begin(byteSpec, failingHarness.hooks)
        val abortFailure = assertThrows<IllegalStateException> { handle.abort() }
        assertSame(closeScopeError, abortFailure)
        assertTrue(abortFailure.suppressed.any { it === layer1AbortError })
        assertEquals(0L, KernelHound.currentScopeId())

        // end() on violation preserves MazewallAssertionError as primary and chains secondary cleanup failure.
        val cleanupBoom = IllegalStateException("layer1 cleanup boom")
        val violationHarness = SessionHarness(layer1AbortFailure = cleanupBoom)
        val leakSpec =
            IoBoundarySpec
                .builder()
                .scopeName("leak-on-end")
                .forbidFdLeaks(true)
                .maxDbBytesTransferred(1024L)
                .orphanWindow(Duration.ZERO)
                .build()
        val failingHandle = IoBoundarySession.begin(leakSpec, violationHarness.hooks)
        violationHarness.simulateLeak.set(1)
        val assertionError = assertThrows<MazewallAssertionError> { failingHandle.end() }
        assertTrue(assertionError.violations.any { it.rule == ViolationRule.FD_LEAK_DETECTED })
        assertTrue(assertionError.suppressed.any { it === cleanupBoom })
        assertEquals(0L, KernelHound.currentScopeId())

        // Skipped handle is a pure no-op.
        val skipped = IoBoundarySession.skippedHandle()
        assertEquals(0L, skipped.scopeId)
        assertTrue(skipped.isSkipped)
        skipped.end()
        skipped.abort()
        skipped.close()
    }

    @Test
    fun `beginIoBoundary closes cleanly on captured session even after sessionRef is cleared`() {
        val sessionRef = AtomicReference<String?>("live-session")
        val harness = SessionHarness()
        val capturedSessionHooks =
            IoBoundarySessionHooks(
                openScope = { ruleMask, forwardFutex, handler ->
                    val captured = checkNotNull(sessionRef.get())
                    TestProfilerRuntime.openActiveHandlerWithSession(
                        coordinator = harness.coordinator,
                        ruleMask = ruleMask,
                        forwardFutex = forwardFutex,
                        handler = handler,
                        applyMode = { _, _, _ -> assertEquals("live-session", captured) },
                        drainSync = { harness.drainCount.incrementAndGet() },
                        setActiveHandler = { harness.activeHandler.set(it) },
                    )
                },
                snapshotFds = { emptySet() },
                openLayer1Handle = { null },
                scanPreExistingIoUring = { emptyList() },
            )
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("shutdown-while-open")
                .orphanWindow(Duration.ZERO)
                .build()
        val handleForEnd = IoBoundarySession.begin(spec, capturedSessionHooks)
        sessionRef.set(null)
        handleForEnd.end()
        assertEquals(0L, KernelHound.currentScopeId())
        assertNull(harness.activeHandler.get())
        harness.coordinator.resetToIdle(
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { harness.activeHandler.set(it) },
            clearFdTable = {},
        )

        sessionRef.set("live-session")
        val handleForAbort = IoBoundarySession.begin(spec, capturedSessionHooks)
        sessionRef.set(null)
        handleForAbort.abort()
        assertEquals(0L, KernelHound.currentScopeId())
        assertNull(harness.activeHandler.get())
        harness.coordinator.resetToIdle(
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { harness.activeHandler.set(it) },
            clearFdTable = {},
        )
    }

    @Test
    fun `RuntimeScopeCoordinator preserves primary Error when teardown also throws an Error`() {
        val coordinator = RuntimeScopeCoordinator()
        val primaryError = AssertionError("primary error")
        val teardownError = AssertionError("teardown error")
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val thrown =
            assertThrows<AssertionError> {
                coordinator.withActiveScope(
                    ruleMask = 1,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler =
                        object : InspectedNotifHandler {
                            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue

                            override fun onInspectionExpired(notifId: Long) = Unit
                        },
                    applyMode = { mask, _, _ ->
                        if (mask == 0) throw teardownError
                    },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    throw primaryError
                }
            }
        assertSame(primaryError, thrown)
        assertTrue(thrown.suppressed.any { it === teardownError })
        assertNull(activeHandler.get())
    }

    @Test
    fun `RuntimeScopeCoordinator promotes fatal teardown Error over non-fatal primary Exception and guards setActiveHandler`() {
        val coordinator = RuntimeScopeCoordinator()
        val primaryException = IllegalStateException("primary exception")
        val teardownError = AssertionError("fatal teardown error")
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val noopHandler =
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue

                override fun onInspectionExpired(notifId: Long) = Unit
            }
        val promoted =
            assertThrows<AssertionError> {
                coordinator.withActiveScope(
                    ruleMask = 1,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler = noopHandler,
                    applyMode = { mask, _, _ ->
                        if (mask == 0) throw teardownError
                    },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    throw primaryException
                }
            }
        assertSame(teardownError, promoted)
        assertTrue(promoted.suppressed.any { it === primaryException })
        assertNull(activeHandler.get())

        val handlerFailure = IllegalStateException("setActiveHandler boom")
        val preserved =
            assertThrows<IllegalStateException> {
                coordinator.withActiveScope(
                    ruleMask = 1,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler = noopHandler,
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { handler ->
                        if (handler == null) throw handlerFailure
                        activeHandler.set(handler)
                    },
                ) {
                    throw primaryException
                }
            }
        assertSame(primaryException, preserved)
        assertTrue(preserved.suppressed.any { it === handlerFailure })
    }

    @Test
    fun `beginIoBoundary on stopped TestInspectorBridge skips IPC on abort and pops cleanly while end fails with ExecutionException`() {
        val bridge =
            dev.mazewall.kernelhound.internal.testing.TestInspectorBridge(
                dev.mazewall.enforcer.api
                    .MockNativeEngine(),
                dev.mazewall.platform.syscall.Arch
                    .current(),
            )
        assertTrue(bridge.stopAndJoin())
        assertTrue(bridge.isStopped())

        val directExecEx =
            assertThrows<java.util.concurrent.ExecutionException> {
                bridge.submitFutexQuery(1L, emptyList()).get(5L, TimeUnit.SECONDS)
            }
        val directCause = directExecEx.cause
        assertTrue(directCause is IllegalStateException && directCause.message.orEmpty().contains("stopped"))

        val coordinator = RuntimeScopeCoordinator()
        val layer1Aborts = AtomicInteger(0)
        val stoppedHooks =
            IoBoundarySessionHooks(
                openScope = { ruleMask, forwardFutex, handler ->
                    TestProfilerRuntime.openActiveHandlerWithSession(
                        coordinator = coordinator,
                        ruleMask = ruleMask,
                        forwardFutex = forwardFutex,
                        handler = handler,
                        applyMode = { mask, _, _ ->
                            if (mask == 0) {
                                bridge.submitFutexQuery(2L, emptyList()).get(5L, TimeUnit.SECONDS)
                            }
                        },
                        drainSync = {
                            bridge.submitFutexQuery(3L, emptyList()).get(5L, TimeUnit.SECONDS)
                        },
                        setActiveHandler = { bridge.activeHandler.set(it) },
                        isSessionStopped = bridge::isStopped,
                    )
                },
                snapshotFds = { emptySet() },
                openLayer1Handle = { _ ->
                    object : ScopeHandle {
                        override fun end(): ScopedBillOfBehavior = ScopedBillOfBehavior("test", emptyList())

                        override fun abort() {
                            layer1Aborts.incrementAndGet()
                        }

                        override fun close() = abort()
                    }
                },
                scanPreExistingIoUring = { emptyList() },
            )
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("stopped-session")
                .maxDbBytesTransferred(1024L)
                .orphanWindow(Duration.ZERO)
                .build()

        // abort() / close() skips IPC when session is stopped while still popping coordinator/handler/registration/Layer1.
        IoBoundarySession.begin(spec, stoppedHooks).use { handle ->
            assertTrue(handle.scopeId > 0L)
        }
        assertEquals(0L, KernelHound.currentScopeId())
        assertNull(bridge.activeHandler.get())
        assertEquals(1, layer1Aborts.get())
        coordinator.resetToIdle(
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { bridge.activeHandler.set(it) },
            clearFdTable = {},
        )

        // end() fails closed with ExecutionException(IllegalStateException("...stopped")) and still cleans up all state.
        val endHandle = IoBoundarySession.begin(spec, stoppedHooks)
        val endEx = assertThrows<java.util.concurrent.ExecutionException> { endHandle.end() }
        val endCause = endEx.cause
        assertTrue(endCause is IllegalStateException && endCause.message.orEmpty().contains("stopped"))
        assertEquals(0L, KernelHound.currentScopeId())
        assertNull(bridge.activeHandler.get())
        assertEquals(2, layer1Aborts.get())
        coordinator.resetToIdle(
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { bridge.activeHandler.set(it) },
            clearFdTable = {},
        )
    }

    @Test
    fun `beginIoBoundary emits positive scopeId scope_open and idempotent scope_close and enforces forbidNativeThreadLeaks`() {
        val tempDir =
            java.nio.file.Files
                .createTempDirectory("mazewall-session-recorder-")
        try {
            val recorder =
                dev.mazewall.kernelhound.internal.testing.ResilienceSuiteRecorder
                    .fromBasePath(tempDir.resolve("events").toString(), pid = 4242L)
            val snapshotCalls = AtomicInteger(0)
            val leakedTask =
                dev.mazewall.kernelhound.internal.testing.NativeTaskEntry(
                    key =
                        dev.mazewall.kernelhound.internal.testing
                            .NativeTaskKey(tid = 9001, startTimeTicks = 12345L),
                    comm = "native-leaker",
                )
            val baseHarness = SessionHarness()
            val hooks =
                IoBoundarySessionHooks(
                    openScope = baseHarness.hooks.openScope,
                    snapshotFds = baseHarness.hooks.snapshotFds,
                    openLayer1Handle = baseHarness.hooks.openLayer1Handle,
                    scanPreExistingIoUring = baseHarness.hooks.scanPreExistingIoUring,
                    snapshotNativeTasks = { spec ->
                        val nativeEnabled =
                            (spec.threadLeakPolicy as? dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid)?.nativeOsThreads == true
                        if (!nativeEnabled) {
                            null
                        } else if (snapshotCalls.getAndIncrement() == 0) {
                            emptyMap()
                        } else {
                            mapOf(leakedTask.key to leakedTask)
                        }
                    },
                    resilienceRecorder = recorder,
                )
            val nativeSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("begin-native-leak")
                    .threadLeakPolicy(
                        dev.mazewall.kernelhound.api.ThreadLeakPolicy
                        .forbidNative(),
                    ).orphanWindow(Duration.ZERO)
                    .build()

            val endHandle = IoBoundarySession.begin(nativeSpec, hooks)
            val endScopeId = endHandle.scopeId
            assertTrue(endScopeId > 0L)
            val err = assertThrows<MazewallAssertionError> { endHandle.end() }
            assertTrue(
                err.violations.any { it.rule == ViolationRule.NATIVE_THREAD_LEAK_DETECTED },
                "Expected NATIVE_THREAD_LEAK_DETECTED, got: ${err.violations}",
            )

            // Also verify abort() emits scope_close idempotently
            val abortSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("begin-abort-scope")
                    .orphanWindow(Duration.ZERO)
                    .build()
            val abortHandle = IoBoundarySession.begin(abortSpec, hooks)
            val abortScopeId = abortHandle.scopeId
            assertTrue(abortScopeId > endScopeId)
            abortHandle.abort()

            assertTrue(recorder.flush())
            val lines =
                java.nio.file.Files
                    .readAllLines(recorder.resolvedOutputPath!!)
                    .filter(String::isNotBlank)
            val opens = lines.filter { it.contains("\"type\":\"scope_open\"") }
            val closes = lines.filter { it.contains("\"type\":\"scope_close\"") }
            assertEquals(2, opens.size)
            assertEquals(2, closes.size)
            assertTrue(
                opens.any {
                    it.contains("\"scopeId\":$endScopeId") &&
                        it.contains("\"scopeName\":\"begin-native-leak\"") &&
                        it.contains("\"forbidNativeThreadLeaks\":true")
                },
            )
            assertTrue(closes.any { it.contains("\"scopeId\":$endScopeId") && it.contains("\"scopeName\":\"begin-native-leak\"") })
            assertTrue(opens.any { it.contains("\"scopeId\":$abortScopeId") && it.contains("\"scopeName\":\"begin-abort-scope\"") })
            assertTrue(closes.any { it.contains("\"scopeId\":$abortScopeId") && it.contains("\"scopeName\":\"begin-abort-scope\"") })
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    private fun assertFlagged(
        spec: IoBoundarySpec,
        expectedRule: ViolationRule,
        observation: IoSyscallObservation,
    ) {
        val evaluator = IoBoundaryEvaluator(spec)
        evaluator.evaluateSyscall(observation)
        val rules = evaluator.violations().map { it.rule }
        assertTrue(
            expectedRule in rules,
            "Expected $expectedRule for ${observation.syscall} (path=${observation.pathOperand}, secondary=${observation.secondaryPathOperand}), got $rules",
        )
    }

    private fun obs(
        syscall: Syscall,
        fdMeta: ObservedFdMetadata?,
        correlation: TaskCorrelation,
        pathOperand: String? = null,
        secondaryPath: String? = null,
        writeIntent: Boolean = false,
        mmapFlags: Int = 0,
        mmapProt: Int = 0,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 0,
            fdMeta = fdMeta,
            pathOperand = pathOperand,
            correlation = correlation,
            offsetMillis = 1.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 100,
                    notifId = 0L,
                    hasPathWriteIntent = writeIntent,
                    mmapFlags = mmapFlags,
                    mmapProt = mmapProt,
                    secondaryPathOperand = secondaryPath,
                ),
        )

    private class SessionHarness(
        private val closeFailure: Throwable? = null,
        private val layer1AbortFailure: Throwable? = null,
    ) {
        val coordinator = RuntimeScopeCoordinator()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val drainCount = AtomicInteger(0)
        val simulateLeak = AtomicInteger(0)

        val hooks =
            IoBoundarySessionHooks(
                openScope = { ruleMask, forwardFutex, handler ->
                    val token =
                        coordinator.openActiveScope(
                            ruleMask = ruleMask,
                            forwardFutex = forwardFutex,
                            resetFutexCounts = false,
                            handler = handler,
                            applyMode = { _, _, _ -> },
                            drainSync = { drainCount.incrementAndGet() },
                            setActiveHandler = { activeHandler.set(it) },
                        )
                    ActiveRuntimeScopeHandle(
                        token = token,
                        verifyTop = { tok -> coordinator.verifyTopOfStack(tok) },
                        closeScope = { tok, primaryFailure, _ ->
                            coordinator.closeActiveScope(
                                token = tok,
                                applyMode = { _, _, _ ->
                                    if (closeFailure != null) throw closeFailure
                                },
                                drainSync = { drainCount.incrementAndGet() },
                                setActiveHandler = { activeHandler.set(it) },
                                primaryFailure = primaryFailure,
                            )
                        },
                    )
                },
                snapshotFds = {
                    if (simulateLeak.get() == 0) {
                        emptySet()
                    } else {
                        setOf(
                            dev.mazewall.kernelhound.internal.testing
                                .DescriptorKey(99, 1L, 999L, "/tmp/leaked"),
                        )
                    }
                },
                openLayer1Handle = { _ ->
                    object : ScopeHandle {
                        override fun end(): ScopedBillOfBehavior = ScopedBillOfBehavior("test", emptyList())

                        override fun abort() {
                            if (layer1AbortFailure != null) throw layer1AbortFailure
                        }

                        override fun close() = abort()
                    }
                },
                scanPreExistingIoUring = { emptyList() },
            )
    }

    private companion object {
        const val PROT_READ = 0x1
        const val PROT_WRITE = 0x2
        const val MAP_SHARED = 0x1
        const val MAP_PRIVATE = 0x2
    }
}
