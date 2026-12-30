@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.testing

import io.mazewall.testing.api.TestProfiler
import io.mazewall.testing.internal.junit.TestProfilerTestPlanCleanupListener
import io.mazewall.testing.internal.testing.InspectedNotifContext
import io.mazewall.testing.internal.testing.InspectedNotifHandler
import io.mazewall.testing.internal.testing.NotifDecision
import io.mazewall.testing.internal.testing.RuntimeLifecycleGate
import io.mazewall.testing.internal.testing.RuntimeScopeCoordinator
import io.mazewall.testing.internal.testing.SessionShutdownHookHandle
import io.mazewall.testing.internal.testing.TestProfilerRuntime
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
import java.util.concurrent.atomic.AtomicBoolean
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
        val clearedCount = AtomicReference(0)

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
                            clearedCount.set(clearedCount.get() + 1)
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
                clearedCount.set(clearedCount.get() + 1)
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
        assertThrows<IllegalStateException> {
            gate.ensureUsable()
        }
    }

    @Test
    fun `resetToIdle is a no-op when no supervisor session was started`() {
        assertFalse(TestProfilerRuntime.hasLiveSession())
        TestProfiler.resetToIdle()
        assertFalse(TestProfilerRuntime.hasLiveSession())
        assertFalse(TestProfilerRuntime.shutdownIfStarted())
        TestProfiler.resetToIdle()
        assertFalse(TestProfilerRuntime.hasLiveSession())
    }

    @Test
    fun `JUnit TestExecutionListener runs shutdown at testPlanExecutionFinished before LauncherSessionListener closes`() {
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
        TestProfiler.resetToIdle()
    }

    @Test
    fun `shutdown removes registered JVM shutdown hook and is idempotent`() {
        val registered = CopyOnWriteArrayList<Thread>()
        val unregistered = CopyOnWriteArrayList<Thread>()
        val handle =
            SessionShutdownHookHandle(
                register = { registered.add(it) },
                unregister = { unregistered.add(it) },
            )
        val hook = Thread { }.apply { name = "test-runtime-hook" }

        assertFalse(handle.isInstalled())
        handle.install(hook)
        assertTrue(handle.isInstalled())
        assertEquals(listOf(hook), registered.toList())

        handle.uninstall()
        assertFalse(handle.isInstalled())
        assertEquals(listOf(hook), unregistered.toList())

        handle.uninstall()
        handle.uninstall(hook)
        assertEquals(listOf(hook), unregistered.toList())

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
