@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound

import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.internal.junit.TestProfilerTestPlanCleanupListener
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InspectedNotifHandler
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.RuntimeLifecycleGate
import dev.mazewall.kernelhound.internal.testing.RuntimeScopeCoordinator
import dev.mazewall.kernelhound.internal.testing.SessionShutdownHookHandle
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.platform.engine.discovery.DiscoverySelectors.selectClass
import org.junit.platform.launcher.LauncherSession
import org.junit.platform.launcher.LauncherSessionListener
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.core.LauncherConfig
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder.request
import org.junit.platform.launcher.core.LauncherFactory
import java.util.ServiceLoader
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class TestProfilerMultiClassLifecycleTest {
    @Test
    fun `resetToIdle rejects call inside active scope and succeeds when idle leaving session reusable`() {
        val coord = RuntimeScopeCoordinator()
        val appliedModes = CopyOnWriteArrayList<Triple<Int, Boolean, Boolean>>()
        val events = CopyOnWriteArrayList<String>()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val firstHandler = noopHandler()
        val secondHandler = noopHandler()
        val clearedCount = AtomicInteger(0)

        coord.withActiveScope(
            ruleMask = 1,
            forwardFutex = true,
            resetFutexCounts = false,
            handler = firstHandler,
            applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
            drainSync = { events.add("scope-drain") },
            setActiveHandler = { activeHandler.set(it) },
        ) {
            val activeEx =
                assertThrows<IllegalStateException> {
                    TestProfilerRuntime.resetToIdle(
                        coordinator = coord,
                        applyMode = { mask, futex, reset ->
                            appliedModes.add(Triple(mask, futex, reset))
                            events.add("reset-apply")
                        },
                        drainSync = { events.add("reset-drain") },
                        setActiveHandler = { activeHandler.set(it) },
                        clearFdTable = {
                            clearedCount.incrementAndGet()
                            events.add("reset-clear")
                        },
                    )
                }
            assertTrue(activeEx.message.orEmpty().contains("resetToIdle()"))
            assertTrue(activeHandler.get() === firstHandler)
            assertEquals(0, clearedCount.get())
            assertTrue(events.isEmpty())
        }

        events.clear()
        appliedModes.clear()
        activeHandler.set(firstHandler)

        TestProfilerRuntime.resetToIdle(
            coordinator = coord,
            applyMode = { mask, futex, reset ->
                appliedModes.add(Triple(mask, futex, reset))
                events.add("reset-apply:$mask:$futex:$reset")
            },
            drainSync = { events.add("reset-drain") },
            setActiveHandler = {
                activeHandler.set(it)
                events.add("reset-handler:${it != null}")
            },
            clearFdTable = {
                clearedCount.incrementAndGet()
                events.add("reset-clear")
            },
        )

        assertEquals(listOf(Triple(0, false, true)), appliedModes.toList())
        assertEquals(listOf("reset-apply:0:false:true", "reset-drain", "reset-handler:false", "reset-clear"), events.toList())
        assertNull(activeHandler.get())
        assertEquals(1, clearedCount.get())

        val reused = AtomicBoolean(false)
        coord.withActiveScope(
            ruleMask = 2,
            forwardFutex = false,
            resetFutexCounts = false,
            handler = secondHandler,
            applyMode = { _, _, _ -> },
            drainSync = {},
            setActiveHandler = { activeHandler.set(it) },
        ) {
            reused.set(activeHandler.get() === secondHandler)
        }
        assertTrue(reused.get(), "Coordinator must remain reusable after resetToIdle()")
        assertNull(activeHandler.get())

        val gate = RuntimeLifecycleGate()
        gate.markShutdown(hadSession = true)
        val postShutdownEx =
            assertThrows<IllegalStateException> {
                TestProfilerRuntime.resetToIdle(
                    coordinator = coord,
                    applyMode = { _, _, _ -> error("must not apply mode after shutdown") },
                    drainSync = { error("must not drain after shutdown") },
                    setActiveHandler = { error("must not clear handler after shutdown") },
                    clearFdTable = { error("must not clear fdTable after shutdown") },
                    gate = gate,
                )
            }
        assertTrue(postShutdownEx.message.orEmpty().contains("resetToIdle()"))
    }

    @Test
    fun `resetToIdle rejects cross-thread call during active scope and preserves interrupt flag`() {
        val coord = RuntimeScopeCoordinator()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val holderFailure = AtomicReference<Throwable?>(null)
        val clearCalled = AtomicInteger(0)

        val holder =
            Thread.ofPlatform().start {
                try {
                    coord.withActiveScope(
                        ruleMask = 1,
                        forwardFutex = false,
                        resetFutexCounts = false,
                        handler = noopHandler(),
                        applyMode = { _, _, _ -> },
                        drainSync = {},
                        setActiveHandler = { activeHandler.set(it) },
                    ) {
                        entered.countDown()
                        check(release.await(5L, TimeUnit.SECONDS))
                    }
                } catch (t: Throwable) {
                    holderFailure.set(t)
                }
            }
        assertTrue(entered.await(5L, TimeUnit.SECONDS))
        try {
            val crossEx =
                assertThrows<IllegalStateException> {
                    TestProfilerRuntime.resetToIdle(
                        coordinator = coord,
                        applyMode = { _, _, _ -> error("must not run while another thread owns scope") },
                        drainSync = {},
                        setActiveHandler = {},
                        clearFdTable = { clearCalled.incrementAndGet() },
                    )
                }
            assertTrue(crossEx.message.orEmpty().contains("resetToIdle()"))
            assertEquals(0, clearCalled.get())
        } finally {
            release.countDown()
            holder.join(5_000L)
        }
        assertNull(holderFailure.get())

        val interruptedDuringApply = AtomicBoolean(true)
        val interruptedDuringDrain = AtomicBoolean(true)
        var restoredAfter = false
        try {
            Thread.currentThread().interrupt()
            TestProfilerRuntime.resetToIdle(
                coordinator = coord,
                applyMode = { _, _, _ -> interruptedDuringApply.set(Thread.currentThread().isInterrupted) },
                drainSync = { interruptedDuringDrain.set(Thread.currentThread().isInterrupted) },
                setActiveHandler = { activeHandler.set(it) },
                clearFdTable = { clearCalled.incrementAndGet() },
            )
            restoredAfter = Thread.interrupted()
        } finally {
            Thread.interrupted()
        }
        assertFalse(interruptedDuringApply.get())
        assertFalse(interruptedDuringDrain.get())
        assertTrue(restoredAfter, "Expected interrupt flag to be restored after resetToIdle()")
        assertEquals(1, clearCalled.get())
    }

    @Test
    fun `resetToIdle is a no-op when no supervisor session was started`() {
        assertFalse(TestProfilerRuntime.hasLiveSession())
        KernelHound.resetToIdle()
        assertFalse(TestProfilerRuntime.hasLiveSession())
        assertFalse(TestProfilerRuntime.shutdownIfStarted())
        KernelHound.resetToIdle()
        assertFalse(TestProfilerRuntime.hasLiveSession())
    }

    @Test
    fun `JUnit TestExecutionListener runs shutdown at testPlanExecutionFinished before LauncherSessionListener closes`() {
        // Classpath META-INF/services auto-registration is exercised live in TestProfilerMultiClassReuseKernelTest.
        val discovered =
            ServiceLoader
                .load(TestExecutionListener::class.java)
                .any { it is TestProfilerTestPlanCleanupListener }
        assertTrue(discovered, "Expected META-INF/services to register TestProfilerTestPlanCleanupListener")

        val events = CopyOnWriteArrayList<String>()
        SyntheticEvents.target = events
        try {
            val sessionListener =
                object : LauncherSessionListener {
                    override fun launcherSessionClosed(session: LauncherSession) {
                        events.add("launcherSessionClosed")
                    }
                }
            val cleanupListener =
                TestProfilerTestPlanCleanupListener(
                    onTestPlanFinished = {
                        val shutDown = TestProfilerRuntime.shutdownIfStarted()
                        events.add("testPlanCleanup:started=$shutDown")
                    },
                )
            val config =
                LauncherConfig
                    .builder()
                    .enableTestExecutionListenerAutoRegistration(false)
                    .enableLauncherSessionListenerAutoRegistration(false)
                    .enablePostDiscoveryFilterAutoRegistration(false)
                    .enableTestEngineAutoRegistration(true)
                    .addLauncherSessionListeners(sessionListener)
                    .addTestExecutionListeners(cleanupListener)
                    .build()
            LauncherFactory.openSession(config).use { session ->
                val discovery =
                    request()
                        .selectors(
                            selectClass(SyntheticFirstTestFixture::class.java),
                            selectClass(SyntheticSecondTestFixture::class.java),
                        ).build()
                session.launcher.execute(discovery)
            }
        } finally {
            SyntheticEvents.target = null
        }

        assertEquals(
            listOf(
                "class:first",
                "class:second",
                "testPlanCleanup:started=false",
                "launcherSessionClosed",
            ),
            events.toList(),
        )
        assertFalse(TestProfilerRuntime.hasLiveSession())
    }

    @Test
    fun `SessionShutdownHookHandle replaces old hook, ignores wrong hook, rejects post-close install, and serializes races`() {
        val registered = CopyOnWriteArrayList<Thread>()
        val unregistered = CopyOnWriteArrayList<Thread>()
        val handle =
            SessionShutdownHookHandle(
                register = { registered.add(it) },
                unregister = { unregistered.add(it) },
            )
        val hook1 = Thread { }.apply { name = "test-runtime-hook-1" }
        val hook2 = Thread { }.apply { name = "test-runtime-hook-2" }
        val wrongHook = Thread { }.apply { name = "wrong-hook" }

        assertFalse(handle.isInstalled())
        assertTrue(handle.install(hook1))
        assertTrue(handle.isInstalled())
        assertEquals(listOf(hook1), registered.toList())

        handle.uninstall(wrongHook)
        assertTrue(handle.isInstalled())
        assertTrue(unregistered.isEmpty())

        assertTrue(handle.install(hook2))
        assertEquals(listOf(hook1, hook2), registered.toList())
        assertEquals(listOf(hook1), unregistered.toList())

        handle.markClosedAndUninstall()
        assertFalse(handle.isInstalled())
        assertEquals(listOf(hook1, hook2), unregistered.toList())

        assertFalse(handle.install(hook1), "install after markClosedAndUninstall must return false without registering")
        assertEquals(listOf(hook1, hook2), registered.toList())

        handle.markClosedAndUninstall()
        handle.uninstall(hook2)
        assertEquals(listOf(hook1, hook2), unregistered.toList())

        repeat(200) { iter ->
            val raceReg = CopyOnWriteArrayList<Thread>()
            val raceUnreg = CopyOnWriteArrayList<Thread>()
            val raceHandle = SessionShutdownHookHandle(register = { raceReg.add(it) }, unregister = { raceUnreg.add(it) })
            val raceHook = Thread { }.apply { name = "race-hook-$iter" }
            val start = CountDownLatch(1)
            val installStarted = AtomicBoolean(false)
            val closeStarted = AtomicBoolean(false)
            val tInstall =
                Thread.ofPlatform().start {
                    if (start.await(5L, TimeUnit.SECONDS)) {
                        installStarted.set(true)
                        raceHandle.install(raceHook)
                    }
                }
            val tClose =
                Thread.ofPlatform().start {
                    if (start.await(5L, TimeUnit.SECONDS)) {
                        closeStarted.set(true)
                        raceHandle.markClosedAndUninstall()
                    }
                }
            start.countDown()
            tInstall.join(5_000L)
            tClose.join(5_000L)
            assertTrue(!tInstall.isAlive && !tClose.isAlive, "iteration $iter race threads did not exit within timeout")
            assertTrue(installStarted.get(), "iteration $iter tInstall timed out waiting on start latch")
            assertTrue(closeStarted.get(), "iteration $iter tClose timed out waiting on start latch")
            assertFalse(raceHandle.isInstalled(), "iteration $iter leaked installed hook")
            assertEquals(raceReg.toSet(), raceUnreg.toSet(), "iteration $iter registered=${raceReg.size} unregistered=${raceUnreg.size}")
        }

        TestProfilerRuntime.shutdown()
        TestProfilerRuntime.shutdown()
        assertFalse(TestProfilerRuntime.hasLiveSession())
    }

    private fun noopHandler(): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue

            override fun onInspectionExpired(notifId: Long) = Unit
        }

    object SyntheticEvents {
        @Volatile
        var target: MutableList<String>? = null
    }

    class SyntheticFirstTestFixture {
        @Test
        fun runsFirstClass() {
            SyntheticEvents.target?.add("class:first")
        }
    }

    class SyntheticSecondTestFixture {
        @Test
        fun runsSecondClass() {
            SyntheticEvents.target?.add("class:second")
        }
    }
}
