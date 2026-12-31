@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
import dev.mazewall.kernelhound.internal.testing.LiveStackFrameClassifier
import dev.mazewall.kernelhound.internal.testing.RuntimeBarrierReleaseSink
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.LockSupport

class ActiveTaskAndCorrelatorHardeningTest {
    @Test
    fun `disambiguates 15-char truncated pool using trappedSyscall so Thread sleep and Net poll never blame Java worker`() {
        ActiveTaskRegistry.clearForTest()
        val ready = CountDownLatch(3)
        val stop = AtomicBoolean(false)
        val lock = Any()
        val lockHeld = CountDownLatch(1)

        val lockHolder =
            Thread.ofPlatform().name("lock-holder").start {
                synchronized(lock) {
                    lockHeld.countDown()
                    while (!stop.get()) {
                        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10L))
                    }
                }
            }
        val javaWorker =
            Thread.ofPlatform().name("pay-pool-worker-java").start {
                ready.countDown()
                var acc = 0L
                while (!stop.get()) {
                    acc += System.nanoTime() and 1L
                }
                if (acc == -1L) println(acc)
            }
        val sleepingWorker =
            Thread.ofPlatform().name("pay-pool-worker-sleep").start {
                ready.countDown()
                while (!stop.get()) {
                    try {
                        TimeUnit.SECONDS.sleep(2L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }
        val blockedWorker =
            Thread.ofPlatform().name("pay-pool-worker-block").start {
                lockHeld.await(5L, TimeUnit.SECONDS)
                ready.countDown()
                synchronized(lock) {
                    // Acquired only after test stops lockHolder.
                }
            }

        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitState(sleepingWorker, Thread.State.TIMED_WAITING)
            awaitState(blockedWorker, Thread.State.BLOCKED)

            val sleepCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = 999_901,
                    osThreadNameOverride = "pay-pool-worker",
                    captureStack = true,
                    trappedSyscall = Syscall.CLOCK_NANOSLEEP,
                )
            assertEquals("pay-pool-worker-sleep", sleepCorr.threadName)
            assertTrue(sleepCorr.stackTrace.isNotEmpty())

            val writeCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = 999_902,
                    osThreadNameOverride = "pay-pool-worker",
                    captureStack = true,
                    trappedSyscall = Syscall.WRITE,
                )
            assertEquals("pay-pool-worker-java", writeCorr.threadName)
        } finally {
            stop.set(true)
            sleepingWorker.interrupt()
            LockSupport.unpark(lockHolder)
            javaWorker.join(5_000L)
            sleepingWorker.join(5_000L)
            lockHolder.join(5_000L)
            blockedWorker.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `frame classifier matches className and methodName, preserves user Queue poll, and prefers syscall-family native frames`() {
        val epollWait = StackTraceElement("sun.nio.ch.EPoll", "wait", "EPoll.java", -2)
        val nettyEpollWait = StackTraceElement("io.netty.channel.epoll.Native", "epollWaitNow", "Native.java", -2)
        val kqueuePoll = StackTraceElement("sun.nio.ch.KQueue", "poll", "KQueue.java", -2)
        val unsafePark = StackTraceElement("jdk.internal.misc.Unsafe", "park", "Unsafe.java", -2)
        val objectWait0 = StackTraceElement("java.lang.Object", "wait0", "Object.java", -2)
        val threadSleep = StackTraceElement("java.lang.Thread", "sleepNanos0", "Thread.java", -2)
        val netPoll = StackTraceElement("sun.nio.ch.Net", "poll", "Net.java", -2)
        val userQueuePoll = StackTraceElement("java.util.ArrayDeque", "poll", "ArrayDeque.java", 480)
        val userMyWait = StackTraceElement("com.acme.OrderService", "wait", "OrderService.kt", 42)
        val fileRead = StackTraceElement("java.io.FileInputStream", "readBytes", "FileInputStream.java", -2)
        val javaCompute = StackTraceElement("com.acme.OrderService", "compute", "OrderService.kt", 88)

        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(epollWait, Syscall.POLL))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(nettyEpollWait, Syscall.WRITE))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(kqueuePoll, Syscall.POLL))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(unsafePark, Syscall.NANOSLEEP))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(unsafePark, Syscall.FUTEX))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(objectWait0, Syscall.WRITE))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(objectWait0, Syscall.FUTEX))

        // Thread.sleep and Net.poll are idle ONLY for non-matching syscalls; user Queue.poll/MyClass.wait are NEVER idle.
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(threadSleep, Syscall.NANOSLEEP))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(threadSleep, Syscall.CLOCK_NANOSLEEP))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(threadSleep, Syscall.WRITE))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(netPoll, Syscall.POLL))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(netPoll, Syscall.PPOLL))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(netPoll, Syscall.SELECT))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(netPoll, Syscall.PSELECT6))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(netPoll, Syscall.WRITE))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(userQueuePoll, Syscall.WRITE))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(userQueuePoll, Syscall.POLL))
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(userMyWait, Syscall.WRITE))

        // Thread.State eligibility excludes BLOCKED always and WAITING/TIMED_WAITING unless sleep/futex.
        assertFalse(LiveStackCorrelator.isThreadStateEligible(Thread.State.BLOCKED, Syscall.WRITE))
        assertFalse(LiveStackCorrelator.isThreadStateEligible(Thread.State.BLOCKED, Syscall.NANOSLEEP))
        assertFalse(LiveStackCorrelator.isThreadStateEligible(Thread.State.TIMED_WAITING, Syscall.WRITE))
        assertTrue(LiveStackCorrelator.isThreadStateEligible(Thread.State.TIMED_WAITING, Syscall.NANOSLEEP))
        assertFalse(LiveStackCorrelator.isThreadStateEligible(Thread.State.WAITING, Syscall.NANOSLEEP))
        assertTrue(LiveStackCorrelator.isThreadStateEligible(Thread.State.WAITING, Syscall.FUTEX))

        val workerA = Thread.ofPlatform().name("pool-w-1").unstarted {}
        val workerB = Thread.ofPlatform().name("pool-w-2").unstarted {}

        // Net.poll on POLL beats Java Queue.poll worker cleanly.
        val pollPicked =
            LiveStackCorrelator.selectUniqueActiveCandidate(
                listOf(
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerA, listOf(userQueuePoll)),
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerB, listOf(netPoll)),
                ),
                trappedSyscall = Syscall.POLL,
            )
        assertSame(workerB, pollPicked?.thread)

        // Thread.sleepNanos0 on NANOSLEEP beats even another native I/O worker cleanly.
        val sleepPicked =
            LiveStackCorrelator.selectUniqueActiveCandidate(
                listOf(
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerA, listOf(fileRead)),
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerB, listOf(threadSleep)),
                ),
                trappedSyscall = Syscall.NANOSLEEP,
            )
        assertSame(workerB, sleepPicked?.thread)

        // Two ambiguous Java workers return null instead of blaming the wrong worker.
        val ambiguous =
            LiveStackCorrelator.selectUniqueActiveCandidate(
                listOf(
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerA, listOf(userQueuePoll)),
                    LiveStackCorrelator.ResolvedUnregisteredThread(workerB, listOf(javaCompute)),
                ),
                trappedSyscall = Syscall.WRITE,
            )
        assertNull(ambiguous)
    }

    @Test
    fun `enterTask with non-positive scopeId is a no-op and never masks outer active scopes`() {
        ActiveTaskRegistry.clearForTest()
        val selfTid =
            LinuxNative
                .snapshot()
                .process
                .gettid()
                .value
        try {
            ActiveTaskRegistry.enterTask(0L).use {
                assertEquals(0L, ActiveTaskRegistry.currentScopeId())
                assertFalse(ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false).isTaskActive)
            }
            ActiveTaskRegistry.enterTask(-7L).use {
                assertEquals(0L, ActiveTaskRegistry.currentScopeId())
                assertFalse(ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false).isTaskActive)
            }

            ActiveTaskRegistry.openScope().use { outer ->
                ActiveTaskRegistry.enterTask(0L).use {
                    assertEquals(outer.scopeId, ActiveTaskRegistry.currentScopeId())
                    val corr = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false)
                    assertTrue(corr.isTaskActive)
                    assertEquals(outer.scopeId, corr.scopeId)
                }
                ActiveTaskRegistry.enterTask(-1L).use {
                    assertEquals(outer.scopeId, ActiveTaskRegistry.currentScopeId())
                    val corr = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false)
                    assertTrue(corr.isTaskActive)
                    assertEquals(outer.scopeId, corr.scopeId)
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `evicts dead platformBindings, stale CarrierDirectory reverse entries, and mismatched knownName across tid reuse`() {
        ActiveTaskRegistry.clearForTest()
        val dir = ActiveTaskRegistry.CarrierDirectory()
        dir.record(100, "pool-1-thread-1")
        assertEquals("pool-1-thread-1", dir.nameFor(100))
        assertEquals(100, dir.tidFor("pool-1-thread-1"))

        // TID reuse evicts old reverse name -> tid entry.
        dir.record(100, "ForkJoinPool-1-worker-2")
        assertNull(dir.tidFor("pool-1-thread-1"))
        assertEquals("ForkJoinPool-1-worker-2", dir.nameFor(100))
        assertEquals(100, dir.tidFor("ForkJoinPool-1-worker-2"))

        // Name reuse evicts old tid -> name entry.
        dir.record(200, "ForkJoinPool-1-worker-2")
        assertNull(dir.nameFor(100))
        assertEquals("ForkJoinPool-1-worker-2", dir.nameFor(200))
        assertEquals(200, dir.tidFor("ForkJoinPool-1-worker-2"))

        // Valid 15-char prefix match retains entry; mismatching osName evicts both directions.
        assertEquals("ForkJoinPool-1-worker-2", dir.validatedNameFor(200, "ForkJoinPool-1-"))
        assertNull(dir.validatedNameFor(200, "other-worker-1"))
        assertNull(dir.nameFor(200))
        assertNull(dir.tidFor("ForkJoinPool-1-worker-2"))

        // Non-truncated short osName requires exact equality (prevents "worker-10" matching "worker-1").
        dir.record(300, "worker-10")
        assertNull(dir.validatedNameFor(300, "worker-1"))
        assertNull(dir.nameFor(300))

        // Dead platformBindings entry (unclosed enterTask handle on an exited thread) is evicted on resolveAtFreeze.
        val scope = ActiveTaskRegistry.openScope()
        val leakedTid = AtomicInteger(-1)
        val staleCarrierTid = AtomicInteger(-1)
        try {
            val leakedWorker =
                Thread.ofPlatform().name("leaked-worker-1").start {
                    leakedTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    assertNotNull(ActiveTaskRegistry.enterTask(scope.scopeId))
                }
            leakedWorker.join(5_000L)
            assertFalse(leakedWorker.isAlive)

            val afterDeath =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = leakedTid.get(),
                    osThreadNameOverride = "reused-worker",
                    captureStack = false,
                )
            assertFalse(afterDeath.isTaskActive)
            assertNotEquals("leaked-worker-1", afterDeath.threadName)

            // Mismatched knownName in ActiveTaskRegistry's carriers is evicted on TID reuse.
            val staleWorker =
                Thread.ofPlatform().name("stale-worker-9").start {
                    staleCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    ActiveTaskRegistry.enterTask(scope.scopeId).use {
                        // Recorded (staleCarrierTid <-> "stale-worker-9") in CarrierDirectory.
                    }
                }
            staleWorker.join(5_000L)
            val reusedCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = staleCarrierTid.get(),
                    osThreadNameOverride = "ForkJoinPool-1-",
                    captureStack = false,
                )
            assertFalse(reusedCorr.isTaskActive)
            assertNotEquals("stale-worker-9", reusedCorr.threadName)
            assertNull(reusedCorr.carrierThreadName)
        } finally {
            scope.close()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `isScopeActive reflects live open and closed scope states including nested scopes`() {
        ActiveTaskRegistry.clearForTest()
        try {
            assertFalse(ActiveTaskRegistry.isScopeActive(0L))
            assertFalse(ActiveTaskRegistry.isScopeActive(-1L))
            assertFalse(ActiveTaskRegistry.isScopeActive(999_999L))

            val manual = ActiveTaskRegistry.openScope()
            assertTrue(ActiveTaskRegistry.isScopeActive(manual.scopeId))
            manual.close()
            assertFalse(ActiveTaskRegistry.isScopeActive(manual.scopeId))
            ActiveTaskRegistry.removeScope(manual.scopeId)
            assertFalse(ActiveTaskRegistry.isScopeActive(manual.scopeId))

            var outerId = 0L
            var innerId = 0L
            ActiveTaskRegistry.runInScope { outer ->
                outerId = outer
                assertTrue(ActiveTaskRegistry.isScopeActive(outer))
                ActiveTaskRegistry.runInScope { inner ->
                    innerId = inner
                    assertTrue(ActiveTaskRegistry.isScopeActive(outer))
                    assertTrue(ActiveTaskRegistry.isScopeActive(inner))
                }
                assertTrue(ActiveTaskRegistry.isScopeActive(outer))
                assertFalse(ActiveTaskRegistry.isScopeActive(innerId))
            }
            assertFalse(ActiveTaskRegistry.isScopeActive(outerId))
            assertFalse(ActiveTaskRegistry.isScopeActive(innerId))
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `RuntimeBarrierReleaseSink prestarted worker releases staggered batches and drains cleanly on cancel`() {
        val released = CopyOnWriteArrayList<Long>()
        val sink = RuntimeBarrierReleaseSink { batch -> batch.forEach { released += it } }
        sink.prestartStaggerWorker()
        sink.scheduleStaggered(delayMillis = 0L, notifIds = longArrayOf(101L, 102L, 103L))
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L)
        while (released.size < 3 && System.nanoTime() < deadline) {
            LockSupport.parkNanos(2_000_000L)
        }
        sink.awaitAndDrain()
        assertEquals(listOf(101L, 102L, 103L), released.toList())

        val unusedReleased = CopyOnWriteArrayList<Long>()
        val unusedSink = RuntimeBarrierReleaseSink { batch -> batch.forEach { unusedReleased += it } }
        unusedSink.prestartStaggerWorker()
        unusedSink.awaitAndDrain()
        assertTrue(unusedReleased.isEmpty())
    }

    @Test
    fun `knownCarrier resolves exact thread identity without mixing active sibling worker stack or logicalThreadId`() {
        ActiveTaskRegistry.clearForTest()
        val ready = CountDownLatch(2)
        val stop = AtomicBoolean(false)
        val worker1Tid = AtomicInteger(-1)
        val worker1 =
            Thread.ofPlatform().name("exact-carrier-pool-1").start {
                worker1Tid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                // Record exact carrier mapping for worker1Tid, then exit task so worker1 is unregistered.
                ActiveTaskRegistry.runInScope {
                    assertTrue(ActiveTaskRegistry.currentScopeId() > 0L)
                }
                ready.countDown()
                while (!stop.get()) {
                    try {
                        TimeUnit.SECONDS.sleep(2L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }
        val worker2 =
            Thread.ofPlatform().name("exact-carrier-pool-2").start {
                ready.countDown()
                var acc = 0L
                while (!stop.get()) {
                    acc += System.nanoTime() and 1L
                }
                if (acc == -1L) println(acc)
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitState(worker1, Thread.State.TIMED_WAITING)
            val corr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = worker1Tid.get(),
                    osThreadNameOverride = "exact-carrier-p",
                    captureStack = true,
                    resolveUnregisteredPlatform = true,
                    trappedSyscall = Syscall.CLOCK_NANOSLEEP,
                )
            assertEquals("exact-carrier-pool-1", corr.threadName)
            assertEquals("exact-carrier-pool-1", corr.carrierThreadName)
            assertEquals(worker1.threadId(), corr.logicalThreadId)
            assertNotEquals(worker2.threadId(), corr.logicalThreadId)
        } finally {
            stop.set(true)
            worker1.interrupt()
            worker1.join(5_000L)
            worker2.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `Continuation doYield is scored as parked and LiveStackCorrelator handles BLOCKED futex, PollSelectorImpl, and evictIfMatches`() {
        val doYield = StackTraceElement("jdk.internal.vm.Continuation", "doYield", "Continuation.java", -2)
        val nativeWrite = StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2)
        assertTrue(ActiveTaskRegistry.VirtualStackScoring.isParkedFrame(doYield))
        val yieldScore = ActiveTaskRegistry.VirtualStackScoring.stackActivityScore(listOf(doYield))
        val writeScore = ActiveTaskRegistry.VirtualStackScoring.stackActivityScore(listOf(nativeWrite))
        assertTrue(writeScore > yieldScore, "Native syscall ($writeScore) must outscore Continuation.doYield ($yieldScore)")

        assertTrue(LiveStackCorrelator.isThreadStateEligible(Thread.State.BLOCKED, Syscall.FUTEX))
        assertTrue(LiveStackCorrelator.isThreadStateEligible(Thread.State.BLOCKED, Syscall.FUTEX_WAITV))
        assertFalse(LiveStackCorrelator.isThreadStateEligible(Thread.State.BLOCKED, Syscall.WRITE))

        val pollSelector = StackTraceElement("sun.nio.ch.PollSelectorImpl", "poll", "PollSelectorImpl.java", -2)
        assertFalse(LiveStackCorrelator.isIdlePlatformWaitFrame(pollSelector, Syscall.POLL))
        assertTrue(LiveStackCorrelator.isIdlePlatformWaitFrame(pollSelector, Syscall.WRITE))

        val dir = ActiveTaskRegistry.CarrierDirectory()
        dir.record(42, "carrier-old")
        dir.record(42, "carrier-new")
        dir.evictIfMatches(42, "carrier-old")
        assertEquals("carrier-new", dir.nameFor(42))
        assertEquals(42, dir.tidFor("carrier-new"))
        dir.evictIfMatches(42, "carrier-new")
        assertNull(dir.nameFor(42))
        assertNull(dir.tidFor("carrier-new"))
    }

    @Test
    fun `caches 15-char truncated ForkJoinPool carrier tid when candidate VT is frozen at native syscall frame`() {
        ActiveTaskRegistry.clearForTest()
        val probeCount = AtomicInteger(0)
        val probeTimeouts = CopyOnWriteArrayList<Long>()
        val nativeFrame = StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2)
        val sampler: (Thread?, Long) -> List<StackTraceElement> = { _, timeoutMs ->
            probeCount.incrementAndGet()
            probeTimeouts += timeoutMs
            listOf(nativeFrame)
        }
        try {
            val first =
                ActiveTaskRegistry.matchCarrierForTest(
                    tid = 201,
                    osName = "ForkJoinPool-1-",
                    carrierNames = listOf("ForkJoinPool-1-worker-3"),
                    captureStack = true,
                    stackSampler = sampler,
                )
            val resolvedFirst = requireNotNull(first)
            assertEquals(listOf(nativeFrame), resolvedFirst.stackTrace)
            assertEquals(1, probeCount.get())
            assertEquals(listOf(15L), probeTimeouts.toList())
            assertEquals(
                "ForkJoinPool-1-worker-3",
                ActiveTaskRegistry.carrierDirectoryForTest().validatedNameFor(201, "ForkJoinPool-1-"),
            )
            assertEquals(201, ActiveTaskRegistry.carrierDirectoryForTest().tidFor("ForkJoinPool-1-worker-3"))

            val second =
                ActiveTaskRegistry.matchCarrierForTest(
                    tid = 201,
                    osName = "ForkJoinPool-1-",
                    carrierNames = listOf("ForkJoinPool-1-worker-3"),
                    captureStack = false,
                    stackSampler = sampler,
                )
            assertNotNull(second)
            assertEquals(1, probeCount.get(), "Cached carrier hit must be O(1) without re-sampling")
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `does not pollute carrier directory on 15-char prefix when candidate VT is running pure Java on sibling unmapped carrier`() {
        ActiveTaskRegistry.clearForTest()
        val probeCount = AtomicInteger(0)
        val javaFrame = StackTraceElement("com.example.App", "compute", "App.kt", 42)
        val sampler: (Thread?, Long) -> List<StackTraceElement> = { _, _ ->
            probeCount.incrementAndGet()
            listOf(javaFrame)
        }
        try {
            val matched =
                ActiveTaskRegistry.matchCarrierForTest(
                    tid = 202,
                    osName = "ForkJoinPool-1-",
                    carrierNames = listOf("ForkJoinPool-1-worker-2"),
                    captureStack = true,
                    stackSampler = sampler,
                )
            assertNotNull(matched)
            assertEquals(1, probeCount.get())
            assertNull(ActiveTaskRegistry.carrierDirectoryForTest().tidFor("ForkJoinPool-1-worker-2"))
            assertNull(ActiveTaskRegistry.carrierDirectoryForTest().validatedNameFor(202, "ForkJoinPool-1-"))
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `does not cache 15-char prefix when multiple unmapped candidates match and probes with 15ms timeout`() {
        ActiveTaskRegistry.clearForTest()
        val probeCount = AtomicInteger(0)
        val probeTimeouts = CopyOnWriteArrayList<Long>()
        val javaFrame = StackTraceElement("com.example.App", "compute", "App.kt", 42)
        val nativeFrame = StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2)
        val sampler: (Thread?, Long) -> List<StackTraceElement> = { _, timeoutMs ->
            probeTimeouts += timeoutMs
            if (probeCount.getAndIncrement() == 0) listOf(javaFrame) else listOf(nativeFrame)
        }
        try {
            val matched =
                ActiveTaskRegistry.matchCarrierForTest(
                    tid = 203,
                    osName = "ForkJoinPool-1-",
                    carrierNames = listOf("ForkJoinPool-1-worker-2", "ForkJoinPool-1-worker-3"),
                    captureStack = true,
                    stackSampler = sampler,
                )
            val resolved = requireNotNull(matched)
            assertEquals("ForkJoinPool-1-worker-3", resolved.carrierThreadName)
            assertEquals(listOf(nativeFrame), resolved.stackTrace)
            assertEquals(listOf(15L, 15L), probeTimeouts.toList())
            assertNull(ActiveTaskRegistry.carrierDirectoryForTest().tidFor("ForkJoinPool-1-worker-2"))
            assertNull(ActiveTaskRegistry.carrierDirectoryForTest().tidFor("ForkJoinPool-1-worker-3"))
            assertNull(ActiveTaskRegistry.carrierDirectoryForTest().validatedNameFor(203, "ForkJoinPool-1-"))
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `CarrierDirectory recordIfUnmapped writes atomically only when carrier is unmapped`() {
        val dir = ActiveTaskRegistry.CarrierDirectory()
        assertTrue(dir.recordIfUnmapped(10, "ForkJoinPool-1-worker-1"))
        assertEquals(10, dir.tidFor("ForkJoinPool-1-worker-1"))
        assertEquals("ForkJoinPool-1-worker-1", dir.nameFor(10))

        // Already mapped to tid 10 -> refuse overwrite for tid 20 and preserve tid 20's existing entry.
        dir.record(20, "ForkJoinPool-1-worker-2")
        assertFalse(dir.recordIfUnmapped(20, "ForkJoinPool-1-worker-1"))
        assertEquals(10, dir.tidFor("ForkJoinPool-1-worker-1"))
        assertEquals("ForkJoinPool-1-worker-2", dir.nameFor(20))
        assertEquals(20, dir.tidFor("ForkJoinPool-1-worker-2"))

        // Rebinding tid 20 to an unmapped carrier cleans up its previous reverse entry.
        assertTrue(dir.recordIfUnmapped(20, "ForkJoinPool-1-worker-3"))
        assertNull(dir.tidFor("ForkJoinPool-1-worker-2"))
        assertEquals("ForkJoinPool-1-worker-3", dir.nameFor(20))
        assertEquals(20, dir.tidFor("ForkJoinPool-1-worker-3"))
    }

    @Test
    fun `lookupAlivePlatformBinding and boundPlatformThreads skip closed entries`() {
        ActiveTaskRegistry.clearForTest()
        val selfTid =
            LinuxNative
                .snapshot()
                .process
                .gettid()
                .value
        val current = Thread.currentThread()
        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                val outer = ActiveTaskRegistry.enterTask(scopeId)
                assertTrue(current in ActiveTaskRegistry.boundPlatformThreads())
                val activeCorr = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false, resolveUnregisteredPlatform = false)
                assertTrue(activeCorr.isTaskActive)
                assertEquals(scopeId, activeCorr.scopeId)

                outer.close()
                // runInScope's own owner binding stays active until the scope exits.
                val enclosingCorr = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false, resolveUnregisteredPlatform = false)
                assertTrue(enclosingCorr.isTaskActive)
                assertEquals(scopeId, enclosingCorr.scopeId)
            }
            assertFalse(current in ActiveTaskRegistry.boundPlatformThreads())
            val closedCorr = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false, resolveUnregisteredPlatform = false)
            assertFalse(closedCorr.isTaskActive)
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `disambiguates MCP 3-thread pool, NIO frames, JNI writer via incompatibility exclusion, and keeps FUTEX and unmapped syscalls inclusive`() {
        val fisRead = StackTraceElement("java.io.FileInputStream", "readBytes", "FileInputStream.java", -2)
        val fosWrite = StackTraceElement("java.io.FileOutputStream", "writeBytes", "FileOutputStream.java", -2)
        val unixWrite = StackTraceElement("sun.nio.ch.UnixFileDispatcherImpl", "write0", "UnixFileDispatcherImpl.java", -2)
        val unixRead = StackTraceElement("sun.nio.ch.UnixFileDispatcherImpl", "read0", "UnixFileDispatcherImpl.java", -2)
        val unixForce = StackTraceElement("sun.nio.ch.UnixFileDispatcherImpl", "force0", "UnixFileDispatcherImpl.java", -2)
        val sockWrite = StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2)
        val sockRead = StackTraceElement("sun.nio.ch.SocketDispatcher", "read0", "SocketDispatcher.java", -2)
        val netConnect = StackTraceElement("sun.nio.ch.Net", "connect0", "Net.java", -2)
        val netAccept = StackTraceElement("sun.nio.ch.Net", "accept", "Net.java", -2)
        val customJni = StackTraceElement("com.acme.NativeBridge", "writePacket0", "NativeBridge.java", -2)

        val reader = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("mcp-stdio-client-reader").unstarted {}, listOf(fisRead))
        val stderr = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("mcp-stdio-client-stderr").unstarted {}, listOf(fisRead))
        val writer = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("mcp-stdio-client-writer").unstarted {}, listOf(fosWrite))
        val mcpPool = listOf(reader, stderr, writer)

        assertSame(writer, LiveStackCorrelator.selectUniqueActiveCandidate(mcpPool, Syscall.WRITE))
        assertNull(LiveStackCorrelator.selectUniqueActiveCandidate(mcpPool, Syscall.READ))

        val nioFile =
            listOf(
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-f-w").unstarted {}, listOf(unixWrite)),
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-f-r").unstarted {}, listOf(unixRead)),
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-f-s").unstarted {}, listOf(unixForce)),
            )
        assertEquals("nio-f-w", LiveStackCorrelator.selectUniqueActiveCandidate(nioFile, Syscall.WRITE)?.thread?.name)
        assertEquals("nio-f-r", LiveStackCorrelator.selectUniqueActiveCandidate(nioFile, Syscall.PREAD64)?.thread?.name)
        assertEquals("nio-f-s", LiveStackCorrelator.selectUniqueActiveCandidate(nioFile, Syscall.FDATASYNC)?.thread?.name)

        val nioNet =
            listOf(
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-s-w").unstarted {}, listOf(sockWrite)),
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-s-r").unstarted {}, listOf(sockRead)),
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-s-c").unstarted {}, listOf(netConnect)),
                LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("nio-s-a").unstarted {}, listOf(netAccept)),
            )
        assertEquals("nio-s-w", LiveStackCorrelator.selectUniqueActiveCandidate(nioNet, Syscall.SENDTO)?.thread?.name)
        assertEquals("nio-s-r", LiveStackCorrelator.selectUniqueActiveCandidate(nioNet, Syscall.RECVMSG)?.thread?.name)
        assertEquals("nio-s-c", LiveStackCorrelator.selectUniqueActiveCandidate(nioNet, Syscall.CONNECT)?.thread?.name)
        assertEquals("nio-s-a", LiveStackCorrelator.selectUniqueActiveCandidate(nioNet, Syscall.ACCEPT4)?.thread?.name)

        val jniCand = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("jni-writer").unstarted {}, listOf(customJni))
        assertSame(jniCand, LiveStackCorrelator.selectUniqueActiveCandidate(listOf(reader, stderr, jniCand), Syscall.WRITE))

        // FUTEX/FUTEX_WAITV and unmapped syscalls never mark FileInputStream.readBytes incompatible.
        assertTrue(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(fisRead, Syscall.WRITE))
        assertFalse(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(fisRead, Syscall.READ))
        assertFalse(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(fisRead, Syscall.FUTEX))
        assertFalse(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(fisRead, Syscall.FUTEX_WAITV))
        assertFalse(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(fisRead, Syscall.CLOSE))
        assertFalse(LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(customJni, Syscall.WRITE))
    }

    @Test
    fun `LiveStackFrameClassifier native syscall families are pairwise disjoint and avoid idle selectors`() {
        val seen = HashMap<Pair<String, String>, LiveStackFrameClassifier.NativeSyscallFamily>()
        for ((family, frames) in LiveStackFrameClassifier.FRAMES_BY_FAMILY) {
            for (frame in frames) {
                val previous = seen.put(frame, family)
                assertNull(previous, "Frame $frame duplicated in $previous and $family")
                assertFalse(
                    frame in LiveStackFrameClassifier.ALWAYS_IDLE_SELECTOR_FRAMES,
                    "Frame $frame overlaps ALWAYS_IDLE_SELECTOR_FRAMES",
                )
            }
        }
        assertEquals(seen, LiveStackFrameClassifier.FAMILY_BY_FRAME)
        assertEquals(LiveStackFrameClassifier.NativeSyscallFamily.entries.toSet(), LiveStackFrameClassifier.FRAMES_BY_FAMILY.keys)
    }

    @Test
    fun `live 3-thread 15-char colliding mcp-stdio-client pipe pool selects writer on WRITE and fails closed on READ`() {
        ActiveTaskRegistry.clearForTest()
        val proc = ProcessBuilder("/bin/sleep", "30").start()
        val stop = AtomicBoolean(false)
        val reader =
            Thread.ofPlatform().daemon(true).name("mcp-stdio-client-reader").start {
                val buf = ByteArray(1024)
                try {
                    while (!stop.get() && proc.inputStream.read(buf) >= 0) {
                        // Drain stdout pipe.
                    }
                } catch (_: java.io.IOException) {
                    // Process destroyed in finally.
                }
            }
        val stderr =
            Thread.ofPlatform().daemon(true).name("mcp-stdio-client-stderr").start {
                val buf = ByteArray(1024)
                try {
                    while (!stop.get() && proc.errorStream.read(buf) >= 0) {
                        // Drain stderr pipe.
                    }
                } catch (_: java.io.IOException) {
                    // Process destroyed in finally.
                }
            }
        val writer =
            Thread.ofPlatform().daemon(true).name("mcp-stdio-client-writer").start {
                val payload = ByteArray(256 * 1024)
                try {
                    while (!stop.get()) {
                        proc.outputStream.write(payload)
                    }
                } catch (_: java.io.IOException) {
                    // Process destroyed in finally.
                }
            }
        try {
            awaitTopFrame(reader, "java.io.FileInputStream", setOf("readBytes", "read0"))
            awaitTopFrame(stderr, "java.io.FileInputStream", setOf("readBytes", "read0"))
            awaitTopFrame(writer, "java.io.FileOutputStream", setOf("writeBytes", "write"))

            val writeCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = 999_911,
                    osThreadNameOverride = "mcp-stdio-clien",
                    captureStack = true,
                    trappedSyscall = Syscall.WRITE,
                )
            assertEquals("mcp-stdio-client-writer", writeCorr.threadName)
            assertTrue(writeCorr.stackTrace.isNotEmpty())

            val readCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = 999_912,
                    osThreadNameOverride = "mcp-stdio-clien",
                    captureStack = true,
                    trappedSyscall = Syscall.READ,
                )
            assertEquals("mcp-stdio-clien", readCorr.threadName)
            assertTrue(readCorr.stackTrace.isEmpty(), "Ambiguous READ must fail closed instead of misattributing stdout vs stderr")
        } finally {
            stop.set(true)
            proc.destroyForcibly()
            proc.waitFor(5L, TimeUnit.SECONDS)
            reader.join(5_000L)
            stderr.join(5_000L)
            writer.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `FFM trampoline unwrapping, idle epoll filtering, AmbiguousPool outcome, and empty-stack pigeonhole soundness`() {
        val lfMh = StackTraceElement("java.lang.invoke.LambdaForm\$MH/0x1", "invoke", "LambdaForm\$MH", -1)
        val lfExact = StackTraceElement("java.lang.invoke.LambdaForm\$MH/0x2", "invokeExact_MT", "LambdaForm\$MH", -1)
        val downcall = StackTraceElement("jdk.internal.foreign.abi.DowncallStub/0x3", "invoke", null, -1)
        val lfDmh = StackTraceElement("java.lang.invoke.LambdaForm\$DMH/0x4", "invokeStatic", "LambdaForm\$DMH", -1)
        val epollFrame = StackTraceElement("com.zaxxer.nuprocess.linux.LibEpoll", "epoll_wait", "LibEpoll.java", 75)
        val writeFrame = StackTraceElement("com.zaxxer.nuprocess.internal.LibC", "write", "LibC.java", 340)
        val pureJavaFrame = StackTraceElement("com.example.App", "loop", "App.kt", 12)

        val ffmEpollStack = listOf(lfMh, lfExact, downcall, lfDmh, lfMh, lfExact, epollFrame)
        val ffmWriteStack = listOf(lfMh, lfExact, downcall, lfDmh, lfMh, lfExact, writeFrame)
        val nonFfmLambdaStack = listOf(lfMh, lfDmh, pureJavaFrame)
        assertTrue(LiveStackFrameClassifier.isInFfmDowncall(ffmEpollStack))
        assertEquals(epollFrame, LiveStackFrameClassifier.effectiveSyscallEntryFrame(ffmEpollStack))
        assertFalse(LiveStackFrameClassifier.isInFfmDowncall(nonFfmLambdaStack))
        assertEquals(lfMh, LiveStackFrameClassifier.effectiveSyscallEntryFrame(nonFfmLambdaStack))

        // >16-frame trampoline stays bounded.
        val deepNoStubBefore16 = List(16) { lfMh } + downcall + epollFrame
        assertFalse(LiveStackFrameClassifier.isInFfmDowncall(deepNoStubBefore16))
        assertEquals(lfMh, LiveStackFrameClassifier.effectiveSyscallEntryFrame(deepNoStubBefore16))
        val deepStubAt2 = listOf(lfMh, lfExact, downcall) + List(15) { lfMh } + epollFrame
        assertTrue(LiveStackFrameClassifier.isInFfmDowncall(deepStubAt2))
        assertEquals(lfMh, LiveStackFrameClassifier.effectiveSyscallEntryFrame(deepStubAt2))

        // Idle epoll_wait filtered only on non-epoll syscalls.
        assertTrue(LiveStackFrameClassifier.checkIdlePlatformWaitFrame(epollFrame, Syscall.WRITE))
        assertFalse(LiveStackFrameClassifier.checkIdlePlatformWaitFrame(epollFrame, Syscall.EPOLL_WAIT))
        assertFalse(LiveStackFrameClassifier.checkIdlePlatformWaitFrame(epollFrame, Syscall.EPOLL_PWAIT))
        assertFalse(LiveStackFrameClassifier.checkIdlePlatformWaitFrame(epollFrame, Syscall.EPOLL_PWAIT2))
        assertFalse(LiveStackFrameClassifier.checkIdlePlatformWaitFrame(epollFrame, null))

        // selectActiveCandidateOutcome filters FFM epoll_wait sibling and prefers FFM downcall over pure-Java sibling.
        val t0 = Thread.ofPlatform().name("NuProcessQueue-0").unstarted {}
        val t1 = Thread.ofPlatform().name("NuProcessQueue-1").unstarted {}
        val cEpoll = LiveStackCorrelator.ResolvedUnregisteredThread(t0, ffmEpollStack)
        val cWrite = LiveStackCorrelator.ResolvedUnregisteredThread(t1, ffmWriteStack)
        val cJava = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.ofPlatform().name("NuProcessQueue-2").unstarted {}, listOf(pureJavaFrame))
        val uniqueWrite = LiveStackCorrelator.selectActiveCandidateOutcome(listOf(cEpoll, cWrite, cJava), Syscall.WRITE)
        assertTrue(uniqueWrite is LiveStackCorrelator.UnregisteredThreadResolution.Unique)
        assertSame(cWrite, (uniqueWrite as LiveStackCorrelator.UnregisteredThreadResolution.Unique).resolved)

        val cWrite2 = LiveStackCorrelator.ResolvedUnregisteredThread(t0, ffmWriteStack)
        val ambiguous = LiveStackCorrelator.selectActiveCandidateOutcome(listOf(cWrite, cWrite2), Syscall.WRITE, allowAmbiguousPool = true)
        assertTrue(ambiguous is LiveStackCorrelator.UnregisteredThreadResolution.AmbiguousPool)
        assertEquals(2, (ambiguous as LiveStackCorrelator.UnregisteredThreadResolution.AmbiguousPool).candidates.size)
        assertEquals(
            LiveStackCorrelator.UnregisteredThreadResolution.Unresolved,
            LiveStackCorrelator.selectActiveCandidateOutcome(listOf(cWrite, cWrite2), Syscall.WRITE, allowAmbiguousPool = false),
        )

        // Pigeonhole soundness: if any eligible candidate produces an empty stack, outcome MUST be Unresolved (never AmbiguousPool).
        val release = CountDownLatch(1)
        val ready = CountDownLatch(3)
        val p0 = Thread
            .ofPlatform()
            .daemon(true)
            .name("ph-pool-0")
            .start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val p1 = Thread
            .ofPlatform()
            .daemon(true)
            .name("ph-pool-1")
            .start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val p2 = Thread
            .ofPlatform()
            .daemon(true)
            .name("ph-pool-2")
            .start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            val pigeonhole =
                dev.mazewall.kernelhound.internal.testing.disambiguateActivePlatformThreadOutcome(
                    candidates = listOf(p0, p1, p2),
                    trappedSyscall = Syscall.FUTEX,
                    stackSampler = { t -> if (t === p1) emptyList() else ffmWriteStack },
                )
            assertEquals(LiveStackCorrelator.UnregisteredThreadResolution.Unresolved, pigeonhole)
        } finally {
            release.countDown()
            p0.join(5_000L)
            p1.join(5_000L)
            p2.join(5_000L)
        }
    }

    private fun awaitTopFrame(
        thread: Thread,
        className: String,
        methodNames: Set<String>,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            val top = LiveStackCorrelator.captureStackTrace(thread).firstOrNull()
            if (top != null && top.className == className && top.methodName in methodNames) return
            LockSupport.parkNanos(2_000_000L)
        }
        error("Timed out waiting for ${thread.name} top frame $className.$methodNames (saw ${thread.stackTrace.firstOrNull()})")
    }

    private fun awaitState(
        thread: Thread,
        expected: Thread.State,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            if (thread.state == expected) return
            LockSupport.parkNanos(2_000_000L)
        }
    }
}
