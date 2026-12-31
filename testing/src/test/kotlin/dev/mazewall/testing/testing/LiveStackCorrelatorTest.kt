@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing.testing

import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.testing.api.IoBoundarySpec
import dev.mazewall.testing.api.NonBlockingSpec
import dev.mazewall.testing.api.OnUnsupportedPlatform
import dev.mazewall.testing.api.TestProfiler
import dev.mazewall.testing.internal.testing.ActiveTaskRegistry
import dev.mazewall.testing.internal.testing.LiveStackCorrelator
import dev.mazewall.testing.internal.testing.TestProfilerRuntime
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.opentest4j.TestAbortedException
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

class LiveStackCorrelatorTest {
    @Test
    fun `correlates active VirtualThread in RUNNABLE state while ignoring parked sibling and distinct unmapped tid`() {
        ActiveTaskRegistry.clearForTest()
        val parkedEntered = CountDownLatch(1)
        val releaseParked = CountDownLatch(1)
        val activeReady = CountDownLatch(1)
        val stopActive = AtomicBoolean(false)
        val parkedId = AtomicLong(-1L)
        val activeId = AtomicLong(-1L)
        val activeCarrierTid = AtomicInteger(-1)

        val scope = ActiveTaskRegistry.openScope()
        val parked =
            Thread.ofVirtual().name("parked-vt").start {
                parkedId.set(Thread.currentThread().threadId())
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    parkedEntered.countDown()
                    releaseParked.await(5L, TimeUnit.SECONDS)
                }
            }
        val active =
            Thread.ofVirtual().name("active-vt").start {
                activeId.set(Thread.currentThread().threadId())
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    activeCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    activeReady.countDown()
                    while (!stopActive.get()) {
                        Thread.onSpinWait()
                    }
                }
            }

        try {
            assertTrue(parkedEntered.await(5L, TimeUnit.SECONDS))
            assertTrue(activeReady.await(5L, TimeUnit.SECONDS))
            awaitParkedState(parked)

            val correlation = ActiveTaskRegistry.resolveAtFreeze(tid = activeCarrierTid.get(), osThreadNameOverride = "ForkJoinPool-1-")
            assertTrue(correlation.isTaskActive)
            assertTrue(correlation.isVirtual)
            assertEquals(activeId.get(), correlation.logicalThreadId)
            assertEquals("active-vt", correlation.threadName)
            assertEquals(scope.scopeId, correlation.scopeId)
            assertTrue(correlation.stackTrace.isNotEmpty())

            // Unregistered sibling carrier sharing the truncated 15-char comm MUST NOT steal active-vt's correlation.
            val stolen = ActiveTaskRegistry.resolveAtFreeze(tid = 999_999, osThreadNameOverride = "ForkJoinPool-1-")
            assertFalse(stolen.isTaskActive)
        } finally {
            stopActive.set(true)
            releaseParked.countDown()
            parked.join(5000L)
            active.join(5000L)
            scope.close()
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }

        val afterClose = ActiveTaskRegistry.resolveAtFreeze(tid = activeCarrierTid.get(), osThreadNameOverride = "ForkJoinPool-1-")
        assertFalse(afterClose.isTaskActive)
    }

    @Test
    fun `checkPlatformGate respects SKIP_NON_LINUX_FAIL_LINUX, SKIP_ALWAYS, and FAIL_ALWAYS`() {
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = false,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(UnsupportedKernelFeatureException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = true,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_ALWAYS,
                isLinux = true,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(UnsupportedPlatformException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = false,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertTrue(
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = true,
                supported = true,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            ),
        )
    }

    @Test
    fun `truncated ForkJoinPool comm match does not poison CarrierDirectory for later tids`() {
        ActiveTaskRegistry.clearForTest()
        val scope = ActiveTaskRegistry.openScope()
        val firstCarrierTid = AtomicInteger(-1)
        val migratedReady = CountDownLatch(1)
        val inSpinLoop = AtomicBoolean(false)
        val entered = CountDownLatch(1)
        val releaseVt = CountDownLatch(1)
        val stopAll = AtomicBoolean(false)
        val migratedCarrierTid = AtomicInteger(-1)

        val vt =
            Thread.ofVirtual().name("migrating-vt").start {
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    firstCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    entered.countDown()
                    releaseVt.await(5L, TimeUnit.SECONDS)
                    migratedCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    migratedReady.countDown()
                    inSpinLoop.set(true)
                    while (!stopAll.get()) {
                        Thread.onSpinWait()
                    }
                }
            }
        val blockers = ArrayList<Thread>()
        try {
            assertTrue(entered.await(5L, TimeUnit.SECONDS))
            awaitParkedState(vt)
            val blockerCount = Runtime.getRuntime().availableProcessors().coerceAtLeast(2)
            val blockersReady = CountDownLatch(blockerCount)
            // Pin available ForkJoinPool carriers long enough to push vt onto a fresh unmapped carrier if possible.
            repeat(blockerCount) { idx ->
                blockers +=
                    Thread.ofVirtual().name("carrier-pin-$idx").start {
                        val tid =
                            LinuxNative
                                .snapshot()
                                .process
                                .gettid()
                                .value
                        blockersReady.countDown()
                        if (tid == firstCarrierTid.get()) {
                            while (!stopAll.get()) Thread.onSpinWait()
                        }
                    }
            }
            assertTrue(blockersReady.await(5L, TimeUnit.SECONDS))
            releaseVt.countDown()
            assertTrue(migratedReady.await(5L, TimeUnit.SECONDS))
            val spinDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
            while (!inSpinLoop.get() && System.nanoTime() < spinDeadline) {
                Thread.onSpinWait()
            }
            assertTrue(inSpinLoop.get())
            if (migratedCarrierTid.get() != firstCarrierTid.get()) {
                val firstProbe = ActiveTaskRegistry.resolveAtFreeze(tid = 888_881, osThreadNameOverride = "ForkJoinPool-1-", captureStack = false)
                assertTrue(firstProbe.isTaskActive)
                // Because "ForkJoinPool-1-" is truncated and vt is running pure Java, tid 888_881 must NOT poison CarrierDirectory.
                val secondProbe = ActiveTaskRegistry.resolveAtFreeze(tid = 888_882, osThreadNameOverride = "ForkJoinPool-1-", captureStack = false)
                assertTrue(secondProbe.isTaskActive)
            }
        } finally {
            stopAll.set(true)
            releaseVt.countDown()
            vt.join(5_000L)
            blockers.forEach { it.join(5_000L) }
            scope.close()
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `LiveStackCorrelator parses carrier names, reads task comm, discovers housekeeping tids, and manages sampler lifecycle`() {
        assertEquals("ForkJoinPool-1-worker-2", LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/runnable@ForkJoinPool-1-worker-2"))
        assertEquals(null, LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/waiting"))
        assertEquals(null, LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/runnable@"))
        assertEquals(null, LiveStackCorrelator.readOsThreadComm(0))
        assertEquals(null, LiveStackCorrelator.readOsThreadComm(999_999_999))
        val selfTid =
            LinuxNative
                .snapshot()
                .process
                .gettid()
                .value
        assertTrue(!LiveStackCorrelator.readOsThreadComm(selfTid).isNullOrEmpty())
        assertTrue(LiveStackCorrelator.discoverJvmHousekeepingTids().isNotEmpty())
        assertTrue(LiveStackCorrelator.captureStackTrace(null).isEmpty())
        val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
        assertTrue(samplerTid > 0)
        assertEquals(samplerTid, LiveStackCorrelator.ensureSamplerStarted())
        assertTrue(LiveStackCorrelator.captureStackTrace(Thread.currentThread()).isNotEmpty())
        LiveStackCorrelator.stopSamplerForShutdown()
    }

    @Test
    fun `ActiveTaskRegistry LIFO activeScopeStack unwinds deterministically in nested and out-of-order closes`() {
        ActiveTaskRegistry.clearForTest()
        Executors.newSingleThreadExecutor().use { probe ->
            try {
                val readFromOtherThread: () -> Long = {
                    probe.submit(Callable { ActiveTaskRegistry.currentScopeId() }).get(5L, TimeUnit.SECONDS)
                }
                assertEquals(0L, readFromOtherThread())

                val s1 = ActiveTaskRegistry.openScope()
                val s2 = ActiveTaskRegistry.openScope()
                val s3 = ActiveTaskRegistry.openScope()
                assertEquals(s3.scopeId, ActiveTaskRegistry.currentScopeId())
                assertEquals(s3.scopeId, readFromOtherThread())

                s3.close()
                assertEquals(s2.scopeId, ActiveTaskRegistry.currentScopeId())
                assertEquals(s2.scopeId, readFromOtherThread())

                s2.close()
                assertEquals(s1.scopeId, ActiveTaskRegistry.currentScopeId())
                assertEquals(s1.scopeId, readFromOtherThread())

                s1.close()
                assertEquals(0L, ActiveTaskRegistry.currentScopeId())
                assertEquals(0L, readFromOtherThread())

                // Out-of-order close removes only the closed scope without corrupting stack order.
                val a = ActiveTaskRegistry.openScope()
                val b = ActiveTaskRegistry.openScope()
                val c = ActiveTaskRegistry.openScope()
                b.close()
                assertEquals(c.scopeId, readFromOtherThread())
                c.close()
                assertEquals(a.scopeId, readFromOtherThread())
                a.close()
                assertEquals(0L, readFromOtherThread())
            } finally {
                ActiveTaskRegistry.clearForTest()
            }
        }
    }

    @Test
    fun `ActiveTaskRegistry runInScope and runInTask bind ScopedValue and clean up on return or exception`() {
        ActiveTaskRegistry.clearForTest()
        try {
            var capturedScopeId = 0L
            val result =
                ActiveTaskRegistry.runInScope { outerId ->
                    capturedScopeId = outerId
                    assertTrue(ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound)
                    assertEquals(outerId, ActiveTaskRegistry.CURRENT_SCOPE_ID.get())
                    assertEquals(outerId, ActiveTaskRegistry.currentScopeId())
                    val nestedVal =
                        ActiveTaskRegistry.runInTask(outerId + 100L) {
                            assertEquals(outerId + 100L, ActiveTaskRegistry.CURRENT_SCOPE_ID.get())
                            assertEquals(outerId + 100L, ActiveTaskRegistry.currentScopeId())
                            "nested-ok"
                        }
                    assertEquals("nested-ok", nestedVal)
                    assertEquals(outerId, ActiveTaskRegistry.CURRENT_SCOPE_ID.get())
                    assertEquals(outerId, ActiveTaskRegistry.currentScopeId())
                    "outer-ok"
                }
            assertEquals("outer-ok", result)
            assertFalse(ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound)
            assertEquals(0L, ActiveTaskRegistry.currentScopeId())
            assertFalse(ActiveTaskRegistry.isScopeAffiliated(capturedScopeId, Thread.currentThread().threadId()))

            var failedScopeId = 0L
            assertThrows(IllegalStateException::class.java) {
                ActiveTaskRegistry.runInScope { sid ->
                    failedScopeId = sid
                    error("boom")
                }
            }
            assertFalse(ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound)
            assertEquals(0L, ActiveTaskRegistry.currentScopeId())
            assertFalse(ActiveTaskRegistry.isScopeAffiliated(failedScopeId, Thread.currentThread().threadId()))
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `enterTask close is idempotent and safe when closed off-thread for platform and virtual threads`() {
        ActiveTaskRegistry.clearForTest()
        val scope = ActiveTaskRegistry.openScope()
        val platformReady = CountDownLatch(1)
        val platformRelease = CountDownLatch(1)
        val platformTid = AtomicInteger(-1)
        val platformHandle = AtomicReference<AutoCloseable?>()
        val platformScopeAfter = AtomicLong(-1L)

        val platformWorker =
            Thread.ofPlatform().name("offclose-plat").start {
                val token = ActiveTaskRegistry.enterTask(scope.scopeId)
                platformHandle.set(token)
                platformTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                platformReady.countDown()
                platformRelease.await(5L, TimeUnit.SECONDS)
                // After off-thread close, localStack must prune cleanly on-thread without throwing.
                platformScopeAfter.set(ActiveTaskRegistry.currentScopeId())
            }

        val vtReady = CountDownLatch(1)
        val vtStop = AtomicBoolean(false)
        val vtHandle = AtomicReference<AutoCloseable?>()
        val vtCarrierTid = AtomicInteger(-1)
        val vtWorker =
            Thread.ofVirtual().name("offclose-vt").start {
                val token = ActiveTaskRegistry.enterTask(scope.scopeId)
                vtHandle.set(token)
                vtCarrierTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                vtReady.countDown()
                while (!vtStop.get()) {
                    Thread.onSpinWait()
                }
            }

        try {
            assertTrue(platformReady.await(5L, TimeUnit.SECONDS))
            assertTrue(vtReady.await(5L, TimeUnit.SECONDS))
            assertTrue(ActiveTaskRegistry.resolveAtFreeze(platformTid.get(), captureStack = false).isTaskActive)

            // Idempotent off-thread close removes bindings immediately without mutating worker's localStack.
            val platToken = checkNotNull(platformHandle.get())
            platToken.close()
            platToken.close()
            assertFalse(ActiveTaskRegistry.resolveAtFreeze(platformTid.get(), captureStack = false).isTaskActive)

            val vtToken = checkNotNull(vtHandle.get())
            vtToken.close()
            vtToken.close()
            assertFalse(
                ActiveTaskRegistry
                    .resolveAtFreeze(vtCarrierTid.get(), osThreadNameOverride = "ForkJoinPool-1-", captureStack = false)
                    .isTaskActive,
            )

            platformRelease.countDown()
            vtStop.set(true)
            platformWorker.join(5_000L)
            vtWorker.join(5_000L)
            assertEquals(scope.scopeId, platformScopeAfter.get())
        } finally {
            platformRelease.countDown()
            vtStop.set(true)
            platformWorker.join(5_000L)
            vtWorker.join(5_000L)
            scope.close()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `TestProfiler wrap overloads and runInTask or callInTask propagate scope dynamically and honor pinned scope`() {
        ActiveTaskRegistry.clearForTest()
        val rawPool = Executors.newFixedThreadPool(2)
        val dynamicExec: Executor = TestProfiler.wrap(rawPool as Executor)
        val dynamicSvc = TestProfiler.wrap(rawPool)
        val dynamicTf = TestProfiler.wrapThreadFactory(Thread.ofPlatform().factory())
        val dynamicVtTf = TestProfiler.wrapThreadFactory(Thread.ofVirtual().factory())
        try {
            // Outside any scope, dynamic executor runs without spurious scope binding.
            val outsideScopeSeen = AtomicLong(-1L)
            val outsideDone = CountDownLatch(1)
            dynamicExec.execute {
                outsideScopeSeen.set(TestProfiler.currentScopeId())
                outsideDone.countDown()
            }
            assertTrue(outsideDone.await(5L, TimeUnit.SECONDS))
            assertEquals(0L, outsideScopeSeen.get())

            // Inside runInScope, pre-wrapped dynamic Executor, ExecutorService, ThreadFactory, Runnable, Callable all see active scopeId.
            ActiveTaskRegistry.runInScope { sid ->
                val execSeen = AtomicLong(-1L)
                val execDone = CountDownLatch(1)
                dynamicExec.execute {
                    execSeen.set(if (ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound) ActiveTaskRegistry.CURRENT_SCOPE_ID.get() else -1L)
                    execDone.countDown()
                }
                assertTrue(execDone.await(5L, TimeUnit.SECONDS))
                assertEquals(sid, execSeen.get())

                assertEquals(sid, dynamicSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))
                val runResultSeen = AtomicLong(-1L)
                val fixedResult =
                    dynamicSvc
                        .submit(Runnable { runResultSeen.set(TestProfiler.currentScopeId()) }, "done")
                        .get(5L, TimeUnit.SECONDS)
                assertEquals("done", fixedResult)
                assertEquals(sid, runResultSeen.get())

                val allScopes =
                    dynamicSvc
                        .invokeAll(listOf(Callable { TestProfiler.currentScopeId() }, Callable { TestProfiler.currentScopeId() }))
                        .map { it.get(5L, TimeUnit.SECONDS) }
                assertEquals(listOf(sid, sid), allScopes)
                assertEquals(sid, dynamicSvc.invokeAny(listOf(Callable { TestProfiler.currentScopeId() }), 5L, TimeUnit.SECONDS))

                val tfSeen = AtomicLong(-1L)
                val t1 = dynamicTf.newThread { tfSeen.set(TestProfiler.currentScopeId()) }
                t1.start()
                t1.join(5_000L)
                assertEquals(sid, tfSeen.get())

                val vtSeen = AtomicLong(-1L)
                val vt = dynamicVtTf.newThread { vtSeen.set(TestProfiler.currentScopeId()) }
                vt.start()
                vt.join(5_000L)
                assertEquals(sid, vtSeen.get())

                val wrappedRunnable = TestProfiler.wrapRunnable { execSeen.set(TestProfiler.currentScopeId()) }
                val wrappedCallable = TestProfiler.wrapCallable { TestProfiler.currentScopeId() }
                val pinnedSeen = AtomicLong(-1L)
                TestProfiler.runInTask(sid + 50L) {
                    pinnedSeen.set(TestProfiler.currentScopeId())
                }
                assertEquals(sid + 50L, pinnedSeen.get())
                assertEquals(sid + 60L, TestProfiler.callInTask(sid + 60L) { TestProfiler.currentScopeId() })
                assertEquals(sid, TestProfiler.callInTask { TestProfiler.currentScopeId() })

                rawPool.submit(wrappedRunnable).get(5L, TimeUnit.SECONDS)
                assertEquals(sid, execSeen.get())
                assertEquals(sid, rawPool.submit(wrappedCallable).get(5L, TimeUnit.SECONDS))
            }

            // Pinned overloads always bind the explicitly supplied scopeId even outside a scope.
            val pinnedSvc = TestProfiler.wrap(rawPool, 777L)
            assertEquals(777L, pinnedSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))
            val pinnedTfSeen = AtomicLong(-1L)
            val pinnedTf = TestProfiler.wrapThreadFactory(Thread.ofPlatform().factory(), 888L)
            val pinnedThread = pinnedTf.newThread { pinnedTfSeen.set(TestProfiler.currentScopeId()) }
            pinnedThread.start()
            pinnedThread.join(5_000L)
            assertEquals(888L, pinnedTfSeen.get())
            assertEquals(999L, TestProfiler.wrapCallable(Callable { TestProfiler.currentScopeId() }, 999L).call())

            // Blank scopeName validation on IoBoundarySpec and NonBlockingSpec.
            assertThrows(IllegalArgumentException::class.java) { IoBoundarySpec.builder().scopeName("   ") }
            assertThrows(IllegalArgumentException::class.java) { NonBlockingSpec.builder().scopeName("") }
        } finally {
            dynamicSvc.shutdown()
            assertTrue(dynamicSvc.awaitTermination(5L, TimeUnit.SECONDS))
            assertTrue(dynamicSvc.isShutdown)
            assertTrue(dynamicSvc.isTerminated)
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `pinned wrappers reject non-positive scopeId, stale creationScopeId never rebinds, and service delegates batch and close`() {
        ActiveTaskRegistry.clearForTest()
        val rawPool = Executors.newFixedThreadPool(2)
        val reusableSvc = TestProfiler.wrap(Executors.newFixedThreadPool(2))
        try {
            // All 5 pinned wrap* overloads must reject scopeId <= 0L fail-closed.
            for (badScopeId in listOf(0L, -1L, Long.MIN_VALUE)) {
                assertThrows(IllegalArgumentException::class.java) { TestProfiler.wrap(Executor { it.run() }, badScopeId) }
                assertThrows(IllegalArgumentException::class.java) { TestProfiler.wrap(rawPool, badScopeId) }
                assertThrows(IllegalArgumentException::class.java) {
                    TestProfiler.wrapThreadFactory(Thread.ofPlatform().factory(), badScopeId)
                }
                assertThrows(IllegalArgumentException::class.java) { TestProfiler.wrapRunnable(Runnable {}, badScopeId) }
                assertThrows(IllegalArgumentException::class.java) { TestProfiler.wrapCallable(Callable { 1 }, badScopeId) }
                assertThrows(IllegalArgumentException::class.java) { TestProfiler.runInTask(badScopeId) {} }
                assertThrows(IllegalArgumentException::class.java) { assertEquals(1, TestProfiler.callInTask(badScopeId) { 1 }) }
            }

            // wrapThreadFactory prefers bound ScopedValue CURRENT_SCOPE_ID over submissionScopeId (StructuredTaskScope path).
            val inheritedScopeSeen = AtomicLong(-1L)
            val scopedTf =
                TestProfiler.wrapThreadFactory { runnable ->
                    Thread.ofPlatform().unstarted {
                        ScopedValue.where(ActiveTaskRegistry.CURRENT_SCOPE_ID, 909L).run(runnable)
                    }
                }
            ActiveTaskRegistry.runInScope { outerSid ->
                assertTrue(outerSid != 909L)
                val thread = scopedTf.newThread { inheritedScopeSeen.set(TestProfiler.currentScopeId()) }
                thread.start()
                thread.join(5_000L)
            }
            assertEquals(909L, inheritedScopeSeen.get())

            // Wrapping executors or thread factories mid-scope must NOT rebind to the dead scope after it closes.
            lateinit var midScopeExec: Executor
            lateinit var midScopeSvc: ExecutorService
            lateinit var midScopeTf: ThreadFactory
            var closedScopeId = 0L
            ActiveTaskRegistry.runInScope { sid ->
                closedScopeId = sid
                midScopeExec = TestProfiler.wrap(rawPool as Executor)
                midScopeSvc = TestProfiler.wrap(rawPool)
                midScopeTf = TestProfiler.wrapThreadFactory(Thread.ofPlatform().factory())
                assertEquals(sid, midScopeSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))
            }
            assertFalse(ActiveTaskRegistry.isScopeActive(closedScopeId))

            val staleExecSeen = AtomicLong(-1L)
            val staleExecDone = CountDownLatch(1)
            midScopeExec.execute {
                staleExecSeen.set(TestProfiler.currentScopeId())
                staleExecDone.countDown()
            }
            assertTrue(staleExecDone.await(5L, TimeUnit.SECONDS))
            assertEquals(0L, staleExecSeen.get())
            assertEquals(0L, midScopeSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))

            val staleTfSeen = AtomicLong(-1L)
            val staleThread = midScopeTf.newThread { staleTfSeen.set(TestProfiler.currentScopeId()) }
            staleThread.start()
            staleThread.join(5_000L)
            assertEquals(0L, staleTfSeen.get())

            // Sequential reuse across two distinct scopes + submit(Runnable), invokeAll(timeout), and invokeAny.
            var firstScopeId = 0L
            ActiveTaskRegistry.runInScope { scopeA ->
                firstScopeId = scopeA
                val runnableSeen = AtomicLong(-1L)
                reusableSvc.submit(Runnable { runnableSeen.set(TestProfiler.currentScopeId()) }).get(5L, TimeUnit.SECONDS)
                assertEquals(scopeA, runnableSeen.get())

                val timedBatch =
                    reusableSvc
                        .invokeAll(
                            listOf(Callable { TestProfiler.currentScopeId() }, Callable { TestProfiler.currentScopeId() }),
                            5L,
                            TimeUnit.SECONDS,
                        ).map { it.get(5L, TimeUnit.SECONDS) }
                assertEquals(listOf(scopeA, scopeA), timedBatch)
                assertEquals(
                    scopeA,
                    reusableSvc.invokeAny(listOf(Callable { TestProfiler.currentScopeId() }, Callable { TestProfiler.currentScopeId() })),
                )
            }
            assertEquals(0L, reusableSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))

            ActiveTaskRegistry.runInScope { scopeB ->
                assertTrue(scopeB != firstScopeId)
                assertEquals(scopeB, reusableSvc.submit(Callable { TestProfiler.currentScopeId() }).get(5L, TimeUnit.SECONDS))
            }

            // JDK 25 ExecutorService.close() delegates cleanly and terminates the pool.
            reusableSvc.close()
            assertTrue(reusableSvc.isShutdown)
            assertTrue(reusableSvc.isTerminated)
        } finally {
            rawPool.shutdown()
            assertTrue(rawPool.awaitTermination(5L, TimeUnit.SECONDS))
            reusableSvc.close()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `findUniqueUnregisteredPlatformThread matches unique short name and rejects truncated, blank, or duplicate names`() {
        ActiveTaskRegistry.clearForTest()
        assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread(null))
        assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread(""))
        assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread("   "))
        assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread("mw-long-name-15"))

        val release = CountDownLatch(1)
        val ready = CountDownLatch(4)
        val uniqueTid = AtomicInteger(-1)
        val uniqueThread =
            Thread.ofPlatform().name("mw-uniq-1").start {
                uniqueTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val longNamedThread =
            Thread.ofPlatform().name("mw-long-name-15").start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val dup1 =
            Thread.ofPlatform().name("mw-dup-1").start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val dup2 =
            Thread.ofPlatform().name("mw-dup-1").start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }

        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            assertSame(uniqueThread, LiveStackCorrelator.findUniqueUnregisteredPlatformThread("mw-uniq-1"))
            assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread("mw-long-name-15"))
            assertNull(LiveStackCorrelator.findUniqueUnregisteredPlatformThread("mw-dup-1"))

            // Unregistered platform thread resolves with a captured stack trace when its short comm is unique.
            val corr = ActiveTaskRegistry.resolveAtFreeze(uniqueTid.get(), osThreadNameOverride = "mw-uniq-1", captureStack = true)
            assertFalse(corr.isTaskActive)
            assertTrue(corr.stackTrace.isNotEmpty(), "Expected captured stack trace for unique unregistered platform thread")
        } finally {
            release.countDown()
            uniqueThread.join(5_000L)
            longNamedThread.join(5_000L)
            dup1.join(5_000L)
            dup2.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `nested scopes match ancestor scope via isWithinScope without leaking across siblings`() {
        ActiveTaskRegistry.clearForTest()
        val siblingScopeId = AtomicLong(0L)
        val siblingReady = CountDownLatch(1)
        val siblingRelease = CountDownLatch(1)
        val siblingThread =
            Thread.ofPlatform().name("sibling-scope-worker").start {
                ActiveTaskRegistry.runInScope { sid ->
                    siblingScopeId.set(sid)
                    siblingReady.countDown()
                    siblingRelease.await(5L, TimeUnit.SECONDS)
                }
            }
        try {
            assertTrue(siblingReady.await(5L, TimeUnit.SECONDS))
            val childWorkerLogicalId = AtomicLong(-1L)
            ActiveTaskRegistry.runInScope { outerId ->
                assertTrue(ActiveTaskRegistry.isWithinScope(outerId, outerId))
                assertFalse(ActiveTaskRegistry.isWithinScope(siblingScopeId.get(), outerId))
                assertFalse(ActiveTaskRegistry.isWithinScope(outerId, siblingScopeId.get()))
                ActiveTaskRegistry.runInScope { innerId ->
                    assertTrue(ActiveTaskRegistry.isWithinScope(innerId, outerId))
                    assertFalse(ActiveTaskRegistry.isWithinScope(outerId, innerId))
                    assertFalse(ActiveTaskRegistry.isWithinScope(innerId, siblingScopeId.get()))
                    val child =
                        Thread.ofVirtual().name("nested-child-vt").start {
                            ActiveTaskRegistry.runInTask(innerId) {
                                childWorkerLogicalId.set(Thread.currentThread().threadId())
                            }
                        }
                    child.join(5_000L)
                    assertTrue(ActiveTaskRegistry.isScopeAffiliated(innerId, childWorkerLogicalId.get()))
                    assertTrue(ActiveTaskRegistry.isScopeAffiliated(outerId, childWorkerLogicalId.get()))
                }
                assertTrue(ActiveTaskRegistry.isScopeAffiliated(outerId, childWorkerLogicalId.get()))
            }
        } finally {
            siblingRelease.countDown()
            siblingThread.join(5_000L)
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `closed inner scope retains parent linkage and ancestor affiliation while outer stays live and prunes when outer closes`() {
        ActiveTaskRegistry.clearForTest()
        try {
            var capturedOuter = 0L
            var capturedInner = 0L
            val lateChildLogicalId = AtomicLong(-1L)
            ActiveTaskRegistry.runInScope { outerId ->
                capturedOuter = outerId
                ActiveTaskRegistry.runInScope { innerId ->
                    capturedInner = innerId
                }
                // Inner scope closed, outer still open: linkage and ancestor affiliation must remain intact.
                assertTrue(ActiveTaskRegistry.isWithinScope(capturedInner, outerId))
                val lateChild =
                    Thread.ofVirtual().name("late-inner-child").start {
                        ActiveTaskRegistry.runInTask(capturedInner) {
                            lateChildLogicalId.set(Thread.currentThread().threadId())
                        }
                    }
                lateChild.join(5_000L)
                assertTrue(ActiveTaskRegistry.isScopeAffiliated(outerId, lateChildLogicalId.get()))
            }
            // Once outer root closes, closed subtree is pruned cleanly.
            assertFalse(ActiveTaskRegistry.isWithinScope(capturedInner, capturedOuter))
            assertFalse(ActiveTaskRegistry.isScopeAffiliated(capturedOuter, lateChildLogicalId.get()))
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `off-thread close of nested bindings restores outer binding atomically and never leaks closed entries`() {
        ActiveTaskRegistry.clearForTest()
        val outerScope = ActiveTaskRegistry.openScope()
        val innerScope = ActiveTaskRegistry.openScope()
        val ready = CountDownLatch(1)
        val innerClosedLatch = CountDownLatch(1)
        val outerClosedLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(1)
        val workerTid = AtomicInteger(-1)
        val outerTokenRef = AtomicReference<AutoCloseable?>()
        val innerTokenRef = AtomicReference<AutoCloseable?>()
        val worker =
            Thread.ofPlatform().name("nested-offclose").start {
                workerTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                val tOuter = ActiveTaskRegistry.enterTask(outerScope.scopeId)
                val tInner = ActiveTaskRegistry.enterTask(innerScope.scopeId)
                outerTokenRef.set(tOuter)
                innerTokenRef.set(tInner)
                ready.countDown()
                // Wait until main thread closes inner off-thread, then re-enter inner2 and let main close outer off-thread.
                innerClosedLatch.await(5L, TimeUnit.SECONDS)
                val tInner2 = ActiveTaskRegistry.enterTask(innerScope.scopeId)
                innerTokenRef.set(tInner2)
                outerClosedLatch.await(5L, TimeUnit.SECONDS)
                // Now close tInner2 on-thread after tOuter was closed off-thread: must leave no leaked binding!
                tInner2.close()
                doneLatch.countDown()
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            val tid = workerTid.get()
            assertEquals(innerScope.scopeId, ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).scopeId)

            // (a) Closing inner off-thread restores outer immediately without dropping attribution.
            checkNotNull(innerTokenRef.get()).close()
            val afterInnerOffClose = ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false)
            assertTrue(afterInnerOffClose.isTaskActive)
            assertEquals(outerScope.scopeId, afterInnerOffClose.scopeId)

            innerClosedLatch.countDown()
            // Wait until worker installs tInner2.
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
            while (System.nanoTime() < deadline && ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).scopeId != innerScope.scopeId) {
                Thread.onSpinWait()
            }
            assertEquals(innerScope.scopeId, ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).scopeId)

            // (b) Close outer off-thread while tInner2 is active, then let worker close tInner2 on-thread.
            checkNotNull(outerTokenRef.get()).close()
            assertTrue(ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).isTaskActive)
            outerClosedLatch.countDown()
            assertTrue(doneLatch.await(5L, TimeUnit.SECONDS))
            assertFalse(
                ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).isTaskActive,
                "Expected no leaked closed entry after off-thread outer close + on-thread inner close",
            )

            // Internal ActiveTaskRegistry.runInTask(0L) must not overwrite active binding with scopeId=0L.
            ActiveTaskRegistry.runInTask(0L) {
                val myTid =
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value
                assertEquals(innerScope.scopeId, ActiveTaskRegistry.resolveAtFreeze(myTid, captureStack = false).scopeId)
            }
        } finally {
            innerClosedLatch.countDown()
            outerClosedLatch.countDown()
            worker.join(5_000L)
            innerScope.close()
            outerScope.close()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `resolveUnregisteredPlatformThread recovers 15-char truncated active worker and excludes bound platform threads`() {
        ActiveTaskRegistry.clearForTest()
        val ready = CountDownLatch(3)
        val stop = AtomicBoolean(false)
        val boundTid = AtomicInteger(-1)
        val parkedWorker =
            Thread.ofPlatform().name("reactor-http-epoll-test-1").start {
                ready.countDown()
                while (!stop.get()) {
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(50L))
                }
            }
        val activeWorker =
            Thread.ofPlatform().name("reactor-http-epoll-test-2").start {
                ready.countDown()
                var sink = 0L
                while (!stop.get()) {
                    sink += System.nanoTime() and 1L
                }
                if (sink == -1L) println(sink)
            }
        val boundWorker =
            Thread.ofPlatform().name("mw-bound-1").start {
                ActiveTaskRegistry.enterTask(99L).use {
                    boundTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    ready.countDown()
                    while (!stop.get()) {
                        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(50L))
                    }
                }
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitParkedState(parkedWorker)

            val corr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = 999_998,
                    osThreadNameOverride = "reactor-http-ep",
                    captureStack = true,
                )
            assertFalse(corr.isTaskActive)
            assertEquals("reactor-http-epoll-test-2", corr.threadName)
            assertTrue(corr.stackTrace.isNotEmpty(), "Expected live stack trace for active 15-char truncated worker")

            // Unregistered pthread with same short comm as an already-bound platform thread must not steal its stack.
            val stolenCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = boundTid.get() + 50_000,
                    osThreadNameOverride = "mw-bound-1",
                    captureStack = true,
                )
            assertTrue(stolenCorr.stackTrace.isEmpty(), "Expected bound platform thread to be excluded from unregistered fallback")
        } finally {
            stop.set(true)
            LockSupport.unpark(parkedWorker)
            LockSupport.unpark(boundWorker)
            parkedWorker.join(5_000L)
            activeWorker.join(5_000L)
            boundWorker.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    private fun awaitParkedState(thread: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            val state = thread.state
            if (state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING) return
            Thread.onSpinWait()
        }
    }
}
