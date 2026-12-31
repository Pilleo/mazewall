@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.coroutineContext
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.platform.engine.LinuxNative
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport

class TestProfilerCoroutinesTest {
    @Test
    fun `coroutineContext attaches and restores ActiveTaskRegistry bindings across Default and IO dispatcher hops`() {
        ActiveTaskRegistry.clearForTest()
        val observedTids = ConcurrentHashMap.newKeySet<Int>()
        try {
            ActiveTaskRegistry.runInScope { scopeId ->
                runBlocking(KernelHound.coroutineContext()) {
                    withContext(Dispatchers.Default) {
                        val tid1 = currentTid()
                        observedTids.add(tid1)
                        val corr1 = ActiveTaskRegistry.resolveAtFreeze(tid1, captureStack = false)
                        assertTrue(corr1.isTaskActive)
                        assertEquals(scopeId, corr1.scopeId)

                        delay(15L)

                        val tid2 = currentTid()
                        observedTids.add(tid2)
                        val corr2 = ActiveTaskRegistry.resolveAtFreeze(tid2, captureStack = false)
                        assertTrue(corr2.isTaskActive)
                        assertEquals(scopeId, corr2.scopeId)
                    }

                    withContext(Dispatchers.IO) {
                        val ioTid = currentTid()
                        observedTids.add(ioTid)
                        val ioCorr = ActiveTaskRegistry.resolveAtFreeze(ioTid, captureStack = false)
                        assertTrue(ioCorr.isTaskActive)
                        assertEquals(scopeId, ioCorr.scopeId)
                    }

                    val childJob =
                        launch(Dispatchers.Default) {
                            val tid = currentTid()
                            observedTids.add(tid)
                            assertEquals(scopeId, KernelHound.currentScopeId())
                            assertTrue(ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).isTaskActive)
                        }
                    val childDeferred =
                        async(Dispatchers.IO) {
                            val tid = currentTid()
                            observedTids.add(tid)
                            val corr = ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false)
                            assertTrue(corr.isTaskActive)
                            corr.scopeId
                        }
                    childJob.join()
                    assertEquals(scopeId, childDeferred.await())
                }
            }

            assertTrue(observedTids.isNotEmpty())
            for (tid in observedTids) {
                awaitInactive(tid)
                assertFalse(
                    ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).isTaskActive,
                    "Expected no dangling ActiveTaskRegistry binding on tid=$tid after coroutine completion",
                )
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `coroutineContext clears task binding while suspended and reattaches on resume`() {
        ActiveTaskRegistry.clearForTest()
        val singleThreadPool =
            Executors.newSingleThreadExecutor { runnable ->
                Thread.ofPlatform().name("coro-suspend-1").unstarted(runnable)
            }
        singleThreadPool.asCoroutineDispatcher().use { singleDispatcher ->
            try {
                val workerTid = AtomicInteger(-1)
                runBlocking(singleDispatcher) {
                    workerTid.set(currentTid())
                }
                assertTrue(workerTid.get() > 0)

                val enteredLatch = CountDownLatch(1)
                val resumeGate = CompletableDeferred<Unit>()
                val activeBeforeSuspend = AtomicInteger(0)
                val activeAfterResume = AtomicInteger(0)

                ActiveTaskRegistry.runInScope { scopeId ->
                    runBlocking {
                        val job =
                            launch(singleDispatcher + KernelHound.coroutineContext()) {
                                val corrBefore = ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false)
                                if (corrBefore.isTaskActive && corrBefore.scopeId == scopeId) {
                                    activeBeforeSuspend.incrementAndGet()
                                }
                                enteredLatch.countDown()
                                resumeGate.await()
                                val corrAfter = ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false)
                                if (corrAfter.isTaskActive && corrAfter.scopeId == scopeId) {
                                    activeAfterResume.incrementAndGet()
                                }
                            }
                        assertTrue(enteredLatch.await(5L, TimeUnit.SECONDS))
                        awaitInactive(workerTid.get())
                        assertFalse(
                            ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false).isTaskActive,
                            "Expected no active binding while coroutine is suspended",
                        )
                        resumeGate.complete(Unit)
                        job.join()
                    }
                }

                assertEquals(1, activeBeforeSuspend.get())
                assertEquals(1, activeAfterResume.get())
                awaitInactive(workerTid.get())
                assertFalse(ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false).isTaskActive)
            } finally {
                singleThreadPool.shutdown()
                assertTrue(singleThreadPool.awaitTermination(5L, TimeUnit.SECONDS))
                ActiveTaskRegistry.clearForTest()
            }
        }
    }

    @Test
    fun `nested coroutine contexts override pinned scope and dynamic element resolves current active scope`() {
        ActiveTaskRegistry.clearForTest()
        val dynamicElement = KernelHound.coroutineContext(0L)
        try {
            // Outside any scope, dynamic element attaches nothing.
            runBlocking(dynamicElement) {
                withContext(Dispatchers.Default) {
                    assertFalse(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).isTaskActive)
                }
            }

            ActiveTaskRegistry.runInScope { outerId ->
                runBlocking(dynamicElement) {
                    withContext(Dispatchers.Default) {
                        val corr = ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false)
                        assertTrue(corr.isTaskActive)
                        assertEquals(outerId, corr.scopeId)
                    }
                }

                ActiveTaskRegistry.runInScope { innerId ->
                    runBlocking(KernelHound.coroutineContext(outerId)) {
                        withContext(Dispatchers.Default) {
                            assertEquals(outerId, ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                            withContext(Dispatchers.IO + KernelHound.coroutineContext(innerId)) {
                                val nestedCorr = ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false)
                                assertTrue(nestedCorr.isTaskActive)
                                assertEquals(innerId, nestedCorr.scopeId)
                            }
                            assertEquals(outerId, ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        }
                    }
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `coroutineContext rejects negative scopeId and handles Dispatchers Unconfined cleanly`() {
        ActiveTaskRegistry.clearForTest()
        assertThrows(IllegalArgumentException::class.java) { KernelHound.coroutineContext(-1L) }
        assertThrows(IllegalArgumentException::class.java) { KernelHound.coroutineContext(Long.MIN_VALUE) }

        val resumerPool = Executors.newSingleThreadExecutor { Thread.ofPlatform().name("coro-unconfined-resumer").unstarted(it) }
        try {
            val resumerTid = AtomicInteger(-1)
            val gate = CompletableDeferred<Unit>()
            val beforeScope = AtomicLong(-1L)
            val afterScope = AtomicLong(-1L)

            ActiveTaskRegistry.runInScope { scopeId ->
                runBlocking {
                    val unconfinedJob =
                        launch(Dispatchers.Unconfined + KernelHound.coroutineContext(scopeId)) {
                            beforeScope.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                            gate.await()
                            afterScope.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        }
                    resumerPool
                        .submit(
                            Runnable {
                                resumerTid.set(currentTid())
                                gate.complete(Unit)
                            },
                        ).get(5L, TimeUnit.SECONDS)
                    unconfinedJob.join()
                }
                assertEquals(scopeId, beforeScope.get())
                assertEquals(scopeId, afterScope.get())
                assertFalse(ActiveTaskRegistry.resolveAtFreeze(resumerTid.get(), captureStack = false).isTaskActive)
            }
        } finally {
            resumerPool.shutdown()
            assertTrue(resumerPool.awaitTermination(5L, TimeUnit.SECONDS))
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `coroutineContext restores worker binding after uncaught exception and cancellation`() {
        ActiveTaskRegistry.clearForTest()
        val workerPool = Executors.newSingleThreadExecutor { Thread.ofPlatform().name("coro-cleanup-worker").unstarted(it) }
        val workerDispatcher = workerPool.asCoroutineDispatcher()
        try {
            val workerTid = AtomicInteger(-1)
            runBlocking(workerDispatcher) { workerTid.set(currentTid()) }

            ActiveTaskRegistry.runInScope { scopeId ->
                val supervisorScope = CoroutineScope(SupervisorJob() + workerDispatcher + KernelHound.coroutineContext(scopeId))
                try {
                    val failing =
                        supervisorScope.async<Unit> {
                            assertTrue(ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false).isTaskActive)
                            error("coro-boom")
                        }
                    assertThrows(IllegalStateException::class.java) { runBlocking { failing.await() } }
                    awaitInactive(workerTid.get())
                    assertFalse(ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false).isTaskActive)

                    val entered = CountDownLatch(1)
                    val finallyRan = AtomicBoolean(false)
                    val cancelJob =
                        supervisorScope.launch {
                            awaitCancelledWithFlag(entered, finallyRan)
                        }
                    assertTrue(entered.await(5L, TimeUnit.SECONDS))
                    runBlocking { cancelJob.cancelAndJoin() }
                    assertTrue(finallyRan.get())
                    awaitInactive(workerTid.get())
                    assertFalse(ActiveTaskRegistry.resolveAtFreeze(workerTid.get(), captureStack = false).isTaskActive)
                } finally {
                    supervisorScope.cancel()
                }
            }
        } finally {
            workerDispatcher.close()
            workerPool.shutdown()
            assertTrue(workerPool.awaitTermination(5L, TimeUnit.SECONDS))
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `dynamic CopyableThreadContextElement captures launching scope across nested and sibling scopes`() {
        ActiveTaskRegistry.clearForTest()
        val sharedScope = CoroutineScope(SupervisorJob() + KernelHound.coroutineContext(0L))
        try {
            val jobASuspended = CountDownLatch(1)
            val resumeJobA = CompletableDeferred<Unit>()
            val jobABefore = AtomicLong(-1L)
            val jobAAfter = AtomicLong(-1L)
            val jobAAfterActive = AtomicBoolean(false)
            val jobBSeen = AtomicLong(-1L)

            ActiveTaskRegistry.runInScope { scopeA ->
                val jobA =
                    sharedScope.launch(Dispatchers.Default) {
                        jobABefore.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        jobASuspended.countDown()
                        resumeJobA.await()
                        val corr = ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false)
                        jobAAfterActive.set(corr.isTaskActive)
                        jobAAfter.set(corr.scopeId)
                    }
                assertTrue(jobASuspended.await(5L, TimeUnit.SECONDS))

                // Open nested scopeB while jobA is suspended; jobA must stay pinned to scopeA on resume,
                // while a sibling jobB launched inside scopeB must capture scopeB.
                ActiveTaskRegistry.runInScope { scopeB ->
                    assertTrue(scopeB != scopeA)
                    resumeJobA.complete(Unit)
                    val jobB =
                        sharedScope.launch(Dispatchers.Default) {
                            jobBSeen.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        }
                    runBlocking {
                        jobA.join()
                        jobB.join()
                    }
                    assertEquals(scopeB, jobBSeen.get())
                }

                assertEquals(scopeA, jobABefore.get())
                assertTrue(jobAAfterActive.get())
                assertEquals(scopeA, jobAAfter.get())
            }
        } finally {
            sharedScope.cancel()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `KernelHound loads without NoClassDefFoundError and coroutineContext fails fast when kotlinx-coroutines is absent`() {
        val cpEntries =
            System
                .getProperty("java.class.path")
                .split(java.io.File.pathSeparatorChar)
                .filter { it.isNotBlank() && !it.contains("kotlinx-coroutines") }
                .map {
                    java.nio.file.Path
                        .of(it)
                        .toUri()
                        .toURL()
                }.toTypedArray()

        assertCoroutinesUnavailableFailsFast(cpEntries) { name -> ClassNotFoundException("Hidden by test: $name") }
        assertCoroutinesUnavailableFailsFast(cpEntries) { name -> NoClassDefFoundError("Broken coroutines artifact: $name") }
    }

    private suspend fun awaitCancelledWithFlag(
        entered: CountDownLatch,
        finallyRan: AtomicBoolean,
    ) {
        try {
            entered.countDown()
            CompletableDeferred<Unit>().await()
        } finally {
            finallyRan.set(true)
        }
    }

    private fun assertCoroutinesUnavailableFailsFast(
        cpEntries: Array<java.net.URL>,
        failure: (String) -> Throwable,
    ) {
        val isolatedLoader =
            object : java.net.URLClassLoader(cpEntries, ClassLoader.getPlatformClassLoader()) {
                override fun loadClass(
                    name: String,
                    resolve: Boolean,
                ): Class<*> {
                    if (name.startsWith("kotlinx.coroutines.")) {
                        throw failure(name)
                    }
                    return super.loadClass(name, resolve)
                }
            }
        isolatedLoader.use { loader ->
            val profilerClass = loader.loadClass("dev.mazewall.kernelhound.api.KernelHound")
            val profilerInstance = profilerClass.getField("INSTANCE").get(null)
            val scopeId = profilerClass.getMethod("currentScopeId").invoke(null) as Long
            assertEquals(0L, scopeId)

            val coroutinesKt = loader.loadClass("dev.mazewall.kernelhound.api.KernelHoundCoroutinesKt")
            val method = coroutinesKt.getMethod("coroutineContext", profilerClass, Long::class.javaPrimitiveType)
            val thrown =
                assertThrows(ReflectiveOperationException::class.java) {
                    method.invoke(null, profilerInstance, 1L)
                }
            val cause = thrown.cause
            assertTrue(cause is IllegalStateException, "Expected IllegalStateException, got $cause")
            assertTrue(
                cause?.message.orEmpty().contains("kotlinx-coroutines-core"),
                "Expected clear dependency message, got: ${cause?.message}",
            )
        }
    }

    @Test
    fun `mergeForChild captures launching scope when child launch or withContext overwrites existing dynamic element`() {
        ActiveTaskRegistry.clearForTest()
        val sharedScope = CoroutineScope(SupervisorJob() + KernelHound.coroutineContext(0L))
        try {
            val started = CountDownLatch(1)
            val resume = CompletableDeferred<Unit>()
            val observedAfterSwitch = AtomicLong(-1L)
            val observedWithContext = AtomicLong(-1L)
            var scope1Id = 0L
            lateinit var childJob: kotlinx.coroutines.Job

            ActiveTaskRegistry.runInScope { sid1 ->
                scope1Id = sid1
                childJob =
                    sharedScope.launch(Dispatchers.Default + KernelHound.coroutineContext(0L)) {
                        assertEquals(sid1, ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        started.countDown()
                        resume.await()
                        observedAfterSwitch.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        withContext(Dispatchers.IO + KernelHound.coroutineContext(0L)) {
                            observedWithContext.set(ActiveTaskRegistry.resolveAtFreeze(currentTid(), captureStack = false).scopeId)
                        }
                    }
                assertTrue(started.await(5L, TimeUnit.SECONDS))
            }

            ActiveTaskRegistry.runInScope { sid2 ->
                assertTrue(sid2 != scope1Id)
                resume.complete(Unit)
                runBlocking { childJob.join() }
            }

            assertEquals(scope1Id, observedAfterSwitch.get())
            assertEquals(scope1Id, observedWithContext.get())
        } finally {
            sharedScope.cancel()
            ActiveTaskRegistry.clearForTest()
        }
    }

    private fun currentTid(): Int =
        LinuxNative
            .snapshot()
            .process
            .gettid()
            .value

    private fun awaitInactive(tid: Int) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            if (!ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = false).isTaskActive) return
            LockSupport.parkNanos(1_000_000L)
        }
    }
}
