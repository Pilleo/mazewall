@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.internal.testing.InspectedNotifContext
import io.mazewall.profiler.internal.testing.InspectedNotifHandler
import io.mazewall.profiler.internal.testing.NotifDecision
import io.mazewall.profiler.internal.testing.RuntimeLifecycleGate
import io.mazewall.profiler.internal.testing.RuntimeScopeCoordinator
import io.mazewall.profiler.internal.testing.TestInspectorBridge
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class TestProfilerRuntimeStateTest {
    @Test
    fun `RuntimeScopeCoordinator restores outer handler and mode on nested exit including throw`() {
        val coord = RuntimeScopeCoordinator()
        val appliedModes = CopyOnWriteArrayList<Triple<Int, Boolean, Boolean>>()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val outerHandler = noopHandler()
        val innerHandler = noopHandler()
        var drainCount = 0

        assertThrows<IllegalStateException> {
            coord.withActiveScope(
                ruleMask = 1,
                forwardFutex = false,
                resetFutexCounts = false,
                handler = outerHandler,
                applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
                drainSync = { drainCount++ },
                setActiveHandler = { activeHandler.set(it) },
            ) {
                assertEquals(outerHandler, activeHandler.get())
                coord.withActiveScope(
                    ruleMask = 4,
                    forwardFutex = true,
                    resetFutexCounts = true,
                    handler = innerHandler,
                    applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
                    drainSync = { drainCount++ },
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    assertEquals(innerHandler, activeHandler.get())
                    throw IllegalStateException("inner boom")
                }
            }
        }

        assertNull(activeHandler.get())
        assertEquals(2, drainCount)
        assertEquals(
            listOf(
                Triple(1, false, false),
                Triple(4, true, true),
                Triple(1, false, false),
                Triple(0, false, false),
            ),
            appliedModes.toList(),
        )
    }

    @Test
    fun `RuntimeScopeCoordinator serializes concurrent scopes across threads`() {
        val coord = RuntimeScopeCoordinator()
        val firstEntered = CountDownLatch(1)
        val allowFirstExit = CountDownLatch(1)
        val secondEntered = CountDownLatch(1)
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val overlapping = AtomicBoolean(false)
        val inScope = AtomicBoolean(false)

        val t1 =
            Thread.ofPlatform().start {
                coord.withActiveScope(
                    ruleMask = 1,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler = noopHandler(),
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    if (!inScope.compareAndSet(false, true)) overlapping.set(true)
                    firstEntered.countDown()
                    allowFirstExit.await(5L, TimeUnit.SECONDS)
                    inScope.set(false)
                }
            }

        assertTrue(firstEntered.await(5L, TimeUnit.SECONDS))
        val t2 =
            Thread.ofPlatform().start {
                coord.withActiveScope(
                    ruleMask = 2,
                    forwardFutex = true,
                    resetFutexCounts = false,
                    handler = noopHandler(),
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    if (!inScope.compareAndSet(false, true)) overlapping.set(true)
                    secondEntered.countDown()
                    inScope.set(false)
                }
            }

        assertTrue(!secondEntered.await(150L, TimeUnit.MILLISECONDS), "Second scope must wait until first exits")
        allowFirstExit.countDown()
        t1.join(5_000L)
        t2.join(5_000L)
        assertTrue(!overlapping.get(), "Concurrent scopes must not overlap")
        assertTrue(secondEntered.await(5L, TimeUnit.SECONDS))
        assertNull(activeHandler.get())
    }

    @Test
    fun `RuntimeLifecycleGate rejects post-shutdown reuse while allowing pre-start and double shutdown`() {
        val gate = RuntimeLifecycleGate()
        gate.ensureUsable()
        gate.markShutdown(hadSession = false)
        gate.ensureUsable()

        gate.markShutdown(hadSession = true)
        gate.markShutdown(hadSession = true)
        val ex = assertThrows<IllegalStateException> { gate.ensureUsable() }
        assertTrue(ex.message!!.contains("shutdown()"))
    }

    @Test
    fun `TestInspectorBridge fails pending queries exceptionally when inspector loop crashes`() {
        val bridge = TestInspectorBridge(LinuxNative.snapshot(), Arch.current())
        val query = CompletableFuture<Map<Int, Long>>()
        bridge.pendingQueries[7L] = query
        val boom = IllegalStateException("simulated read failure")

        bridge.failLoopStateForTest(boom)

        val execEx = assertThrows<ExecutionException> { query.get(1L, TimeUnit.SECONDS) }
        assertEquals(boom, execEx.cause)
        assertTrue(bridge.pendingQueries.isEmpty())
    }

    private fun noopHandler(): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue
        }
}
