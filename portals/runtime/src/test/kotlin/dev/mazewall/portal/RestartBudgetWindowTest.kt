package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.AcquiredWorker
import dev.mazewall.portal.internal.BrokerRegistries
import dev.mazewall.portal.internal.DirectWorkerResources
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalCgroupController
import dev.mazewall.portal.internal.PortalCgroupHandle
import dev.mazewall.portal.internal.PortalWorkerLaunchHandle
import dev.mazewall.portal.internal.PortalWorkerOutput
import dev.mazewall.portal.internal.RecycleReason
import dev.mazewall.portal.internal.RestartBudgetDecision
import dev.mazewall.portal.internal.RestartBudgetState
import dev.mazewall.portal.internal.RestartBudgetWindow
import dev.mazewall.portal.internal.RestartCircuitPhase
import dev.mazewall.portal.internal.RestartCrashKind
import dev.mazewall.portal.internal.SlotDestroyer
import dev.mazewall.portal.internal.WorkerOwnership
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RestartBudgetWindowTest {
    @Test
    fun `rejects invalid limits and windows`() {
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(-1, Duration.ofSeconds(1)) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ofNanos(-1)) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ofSeconds(Long.MAX_VALUE)) }
        assertFailsWith<IllegalArgumentException> {
            PortalRestartBudget
                .builder(1, Duration.ofSeconds(1))
                .initialBackoff(Duration.ofSeconds(2))
                .maxBackoff(Duration.ofSeconds(1))
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRestartBudget.builder(1, Duration.ofSeconds(1)).jitterRatio(1.5).build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRestartBudget.builder(1, Duration.ofSeconds(1)).maxBootRestarts(-1).build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRestartBudget.builder(1, Duration.ofSeconds(1)).maxCallRestarts(-1).build()
        }
        val ctorDefaultMax = PortalRestartBudget(3, Duration.ofSeconds(10), initialBackoff = Duration.ofMillis(250))
        assertEquals(Duration.ofMillis(250), ctorDefaultMax.maxBackoff)
        val builderDefaultMax = PortalRestartBudget.builder(3, Duration.ofSeconds(10)).initialBackoff(Duration.ofMillis(250)).build()
        assertEquals(ctorDefaultMax, builderDefaultMax)
    }

    @Test
    fun `attempts expire at the exact monotonic window boundary`() {
        val budget = PortalRestartBudget(1, Duration.ofNanos(10))
        val first = assertIs<RestartBudgetDecision.Allowed>(
            RestartBudgetWindow.request(budget, emptyList(), Long.MAX_VALUE - 4),
        )
        assertEquals(
            RestartBudgetDecision.CooldownUntil(Long.MIN_VALUE + 5),
            RestartBudgetWindow.request(budget, first.attempts, Long.MIN_VALUE + 4),
        )
        val now = Long.MIN_VALUE + 5
        val next = assertIs<RestartBudgetDecision.Allowed>(RestartBudgetWindow.request(budget, first.attempts, now))
        assertEquals(listOf(now), next.attempts)
        assertEquals(
            RestartBudgetDecision.CooldownUntil(15L),
            RestartBudgetWindow.request(PortalRestartBudget(2, Duration.ofNanos(10)), listOf(1L, 5L, 8L), 9L),
        )
        assertEquals(
            RestartBudgetDecision.Exhausted,
            RestartBudgetWindow.request(PortalRestartBudget(0, budget.window), emptyList(), now),
        )
    }

    @Test
    fun `exponential backoff with deterministic jitter bounds consecutive failures`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 5, window = Duration.ofSeconds(60))
                .initialBackoff(Duration.ofMillis(100))
                .maxBackoff(Duration.ofMillis(350))
                .jitterRatio(0.2)
                .build()

        // jitterSample = 0.5 -> zero jitter delta (exact exponential curve capped at maxBackoff)
        assertEquals(Duration.ofMillis(100).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 1, 0.5))
        assertEquals(Duration.ofMillis(200).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 2, 0.5))
        assertEquals(Duration.ofMillis(350).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 3, 0.5))
        assertEquals(Duration.ofMillis(350).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 10, 0.5))

        // jitterSample = 0.0 -> -20%
        assertEquals(Duration.ofMillis(80).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 1, 0.0))
        // jitterSample = 1.0 -> +20% (still clamped to maxBackoff)
        assertEquals(Duration.ofMillis(120).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 1, 1.0))
        assertEquals(Duration.ofMillis(350).toNanos(), RestartBudgetWindow.computeBackoffNanos(budget, 3, 1.0))
        // Near Long.MAX_VALUE maxBackoff must clamp cleanly instead of overflowing to 1 ns
        val hugeBudget =
            PortalRestartBudget
                .builder(maxRestarts = 1, window = Duration.ofSeconds(1))
                .initialBackoff(Duration.ofNanos(Long.MAX_VALUE))
                .maxBackoff(Duration.ofNanos(Long.MAX_VALUE))
                .jitterRatio(0.5)
                .build()
        assertEquals(Long.MAX_VALUE, RestartBudgetWindow.computeBackoffNanos(hugeBudget, 1, 1.0))
    }

    @Test
    fun `half-open allows strictly one probe, resets on ready, and escalates on probe failure`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 1, window = Duration.ofSeconds(10))
                .initialBackoff(Duration.ofSeconds(1))
                .maxBackoff(Duration.ofSeconds(8))
                .jitterRatio(0.0)
                .build()

        var state = RestartBudgetState()
        // First failure allowed, enters BACKOFF
        val s1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 0L, jitterSample = 0.5)
        assertIs<RestartBudgetDecision.Allowed>(s1.decision)
        state = s1.state
        assertIs<RestartCircuitPhase.Backoff>(state.phase)

        // During backoff -> rejected
        val sDuringBackoff = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 500_000_000L, jitterSample = 0.5)
        assertIs<RestartBudgetDecision.CooldownUntil>(sDuringBackoff.decision)

        // After backoff expires, second crash hits window limit -> enters COOLDOWN
        val s2 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_000_000_000L, jitterSample = 0.5)
        val cooldown = assertIs<RestartBudgetDecision.CooldownUntil>(s2.decision)
        state = s2.state
        assertIs<RestartCircuitPhase.Cooldown>(state.phase)

        // After cooldown expires -> HALF_OPEN allows strictly 1 probe
        val probeAt = cooldown.untilNanos
        val sProbe = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = probeAt, jitterSample = 0.5)
        val probeDecision = assertIs<RestartBudgetDecision.Allowed>(sProbe.decision)
        assertTrue(probeDecision.isHalfOpenProbe)
        state = sProbe.state
        val halfOpen = assertIs<RestartCircuitPhase.HalfOpen>(state.phase)
        assertTrue(halfOpen.probeInFlight)

        // Concurrent second caller during HALF_OPEN is rejected with bounded wait (no Long.MAX_VALUE sentinel)
        val sConcurrent = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = probeAt + 1L, jitterSample = 0.5)
        val concurrentCooldown = assertIs<RestartBudgetDecision.CooldownUntil>(sConcurrent.decision)
        assertEquals(probeAt + 1L + budget.maxBackoffNanos, concurrentCooldown.untilNanos)

        // Probe failure re-enters COOLDOWN with escalated backoff
        val escalated = RestartBudgetWindow.onProbeFailed(budget, state, nowNanos = probeAt + 10L, jitterSample = 0.5)
        assertIs<RestartCircuitPhase.Cooldown>(escalated.phase)
        assertEquals(3, escalated.consecutiveFailures)

        // Probe success (worker READY) resets consecutive failures and returns to CLOSED
        val recovered = RestartBudgetWindow.onWorkerReady(state)
        assertIs<RestartCircuitPhase.Closed>(recovered.phase)
        assertEquals(0, recovered.consecutiveFailures)
    }

    @Test
    fun `separates boot crashes from per-tenant call crashes so poison-pill tenant cannot starve healthy tenant`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 2, window = Duration.ofSeconds(10))
                .maxBootRestarts(1)
                .maxCallRestarts(2)
                .build()

        var state = RestartBudgetState()
        // Tenant A exhausts its call budget (2 crashes -> cooldown)
        val a1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 1_000L, tenantId = "tenant-a")
        assertIs<RestartBudgetDecision.Allowed>(a1.decision)
        state = a1.state
        val a2 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_000L, tenantId = "tenant-a")
        assertIs<RestartBudgetDecision.Allowed>(a2.decision)
        state = a2.state

        // Healthy Tenant B has its own call budget and is NOT exhausted by Tenant A
        val b1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 3_000L, tenantId = "tenant-b")
        assertIs<RestartBudgetDecision.Allowed>(b1.decision)
        state = b1.state

        // Boot crash budget is tracked separately (1 allowed, 2nd enters cooldown)
        val boot1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.BOOT, nowNanos = 4_000L)
        assertIs<RestartBudgetDecision.Allowed>(boot1.decision)
        state = boot1.state
        val boot2 = RestartBudgetWindow.request(budget, state, RestartCrashKind.BOOT, nowNanos = 5_000L)
        assertIs<RestartBudgetDecision.CooldownUntil>(boot2.decision)
    }

    @Test
    fun `poison-pill tenant tripping its circuit never trips global phase or healthy tenants`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 1, window = Duration.ofSeconds(10))
                .initialBackoff(Duration.ofSeconds(1))
                .maxBackoff(Duration.ofSeconds(8))
                .maxCallRestarts(1)
                .build()

        var state = RestartBudgetState()
        val a1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 0L, tenantId = "tenant-a")
        assertIs<RestartBudgetDecision.Allowed>(a1.decision)
        state = a1.state
        assertIs<RestartCircuitPhase.Backoff>(RestartBudgetWindow.phaseFor(state, "tenant-a"))
        assertEquals(RestartCircuitPhase.Closed, state.phase)
        assertEquals(0, state.consecutiveFailures)

        // After backoff expires, tenant-a hits rolling window limit and enters Cooldown.
        val a2 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_000_000_000L, tenantId = "tenant-a")
        val aCooldown = assertIs<RestartBudgetDecision.CooldownUntil>(a2.decision)
        state = a2.state
        assertIs<RestartCircuitPhase.Cooldown>(RestartBudgetWindow.phaseFor(state, "tenant-a"))
        assertEquals(RestartCircuitPhase.Closed, state.phase)
        assertEquals(0, state.consecutiveFailures)

        // Healthy tenant-b and un-tenanted global requests remain completely unaffected.
        val b1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_500_000_000L, tenantId = "tenant-b")
        assertIs<RestartBudgetDecision.Allowed>(b1.decision)
        state = b1.state
        val g1 = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_600_000_000L, tenantId = null)
        assertIs<RestartBudgetDecision.Allowed>(g1.decision)
        state = g1.state

        // Tenant-a HalfOpen probe transitions cleanly on failure and cancellation without touching tenant-b or global.
        val aProbe = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = aCooldown.untilNanos, tenantId = "tenant-a")
        val probeDecision = assertIs<RestartBudgetDecision.Allowed>(aProbe.decision)
        assertTrue(probeDecision.isHalfOpenProbe)
        state = aProbe.state
        assertEquals(RestartCircuitPhase.HalfOpen(probeInFlight = true), RestartBudgetWindow.phaseFor(state, "tenant-a"))

        val cancelled = RestartBudgetWindow.onProbeCancelled(state, tenantId = "tenant-a")
        assertEquals(RestartCircuitPhase.HalfOpen(probeInFlight = false), RestartBudgetWindow.phaseFor(cancelled, "tenant-a"))
        val retryProbe = RestartBudgetWindow.request(budget, cancelled, RestartCrashKind.CALL, nowNanos = aCooldown.untilNanos + 1L, tenantId = "tenant-a")
        assertTrue(assertIs<RestartBudgetDecision.Allowed>(retryProbe.decision).isHalfOpenProbe)

        val failedProbe = RestartBudgetWindow.onProbeFailed(budget, retryProbe.state, nowNanos = aCooldown.untilNanos + 2L, tenantId = "tenant-a")
        assertIs<RestartCircuitPhase.Cooldown>(RestartBudgetWindow.phaseFor(failedProbe, "tenant-a"))
        val recovered = RestartBudgetWindow.onWorkerReady(failedProbe, tenantId = "tenant-a")
        assertEquals(RestartCircuitPhase.Closed, RestartBudgetWindow.phaseFor(recovered, "tenant-a"))
    }

    @Test
    fun `per-tenant state prunes expired entries on write and enforces 1024 LRU cap`() {
        val windowNanos = Duration.ofSeconds(10).toNanos()
        val budget = PortalRestartBudget.builder(maxRestarts = 2, window = Duration.ofNanos(windowNanos)).build()
        var state = RestartBudgetState()

        // Fill to exact cap (1024 distinct tenants) within the same rolling window.
        for (index in 0 until RestartBudgetWindow.MAX_TRACKED_TENANTS) {
            val step = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = index.toLong(), tenantId = "tenant-$index")
            assertIs<RestartBudgetDecision.Allowed>(step.decision)
            state = step.state
        }
        assertEquals(RestartBudgetWindow.MAX_TRACKED_TENANTS, state.tenantStates.size)

        // Refresh tenant-0 so tenant-1 becomes the least-recently-used entry.
        val touched = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 2_000L, tenantId = "tenant-0")
        state = touched.state
        assertEquals(RestartBudgetWindow.MAX_TRACKED_TENANTS, state.tenantStates.size)

        // Adding 200 more tenants never exceeds 1024 and evicts LRU entries (including tenant-1) while keeping tenant-0.
        for (extra in 0 until 200) {
            val id = "tenant-extra-$extra"
            val step = RestartBudgetWindow.request(budget, state, RestartCrashKind.CALL, nowNanos = 3_000L + extra, tenantId = id)
            state = step.state
            assertTrue(state.tenantStates.size <= RestartBudgetWindow.MAX_TRACKED_TENANTS)
        }
        assertEquals(RestartBudgetWindow.MAX_TRACKED_TENANTS, state.tenantStates.size)
        assertTrue("tenant-0" in state.tenantStates, "recently accessed tenant-0 must survive LRU eviction")
        assertNull(state.tenantStates["tenant-1"], "least-recently-used tenant-1 must be evicted")
        assertTrue("tenant-extra-199" in state.tenantStates)

        // Advancing past windowNanos prunes all expired Closed entries on the next write.
        val pruned =
            RestartBudgetWindow.request(
                budget,
                state,
                RestartCrashKind.CALL,
                nowNanos = windowNanos + 10_000L,
                tenantId = "fresh-tenant",
            )
        assertEquals(setOf("fresh-tenant"), pruned.state.tenantStates.keys)
    }

    @Test
    fun `WorkerOwnership never livelocks in HalfOpen when probe hits publishSlot overflow or non-depleted spawn failure`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 1, window = Duration.ofMillis(40))
                .maxBootRestarts(5)
                .maxCallRestarts(1)
                .build()
        val harness = newOwnershipHarness(idleCapacity = 1, restartBudget = budget)
        val extraSlots = Collections.synchronizedList(mutableListOf<WorkerSlot>())
        val spawnCount = AtomicInteger(0)
        val probePublishedAfterRecovery = CountDownLatch(1)
        val probeOverflowTriggered = CountDownLatch(1)
        val probeSpawnFailureTriggered = CountDownLatch(1)
        val fillerSlot = harness.newSlot(pid = 5000L)
        extraSlots.add(fillerSlot)

        harness.nextReplacement = {
            when (val call = spawnCount.incrementAndGet()) {
                1 -> {
                    val slot = harness.newSlot(pid = 1001L).also(extraSlots::add)
                    AcquiredWorker(slot, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 1001L))
                }
                2 -> {
                    // HalfOpen probe #1: force publishSlot == false by filling idle queue while spawning.
                    check(harness.registries.idle.offer(fillerSlot))
                    harness.registries.trackedSlots.add(fillerSlot)
                    probeOverflowTriggered.countDown()
                    val overflow = harness.newSlot(pid = 1002L).also(extraSlots::add)
                    AcquiredWorker(overflow, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 1002L))
                }
                3 -> {
                    // HalfOpen probe #2: fail spawn while fillerSlot is still tracked (depleted == false).
                    probeSpawnFailureTriggered.countDown()
                    throw IllegalStateException("simulated non-depleted probe boot failure")
                }
                else -> {
                    val slot = harness.newSlot(pid = 1000L + call).also(extraSlots::add)
                    AcquiredWorker(slot, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 1000L + call))
                }
            }
        }
        harness.onStarted = {
            if (spawnCount.get() >= 4) probePublishedAfterRecovery.countDown()
        }

        val dead1 = harness.newSlot(pid = 900L)
        harness.registries.trackedSlots.add(dead1)
        try {
            // Crash 1 consumes the single CALL restart attempt and publishes worker 1001.
            harness.ownership.scheduleRecycle(dead1, RecycleReason.WORKER_FAILURE)
            val worker1 = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))

            // Crash 2 enters Cooldown -> cooldown fires HalfOpen probe #1 which hits publishSlot == false.
            harness.registries.idle.remove(worker1)
            harness.ownership.scheduleRecycle(worker1, RecycleReason.WORKER_FAILURE)
            assertTrue(probeOverflowTriggered.await(5, TimeUnit.SECONDS))

            // Wait for maintenance to finish overflow destroy and reset HalfOpen(probeInFlight = false).
            awaitCondition(Duration.ofSeconds(5), "HalfOpen probeInFlight reset after publishSlot overflow") {
                harness.ownership.budgetStateSnapshot().phase == RestartCircuitPhase.HalfOpen(probeInFlight = false)
            }
            assertEquals(
                RestartCircuitPhase.HalfOpen(probeInFlight = false),
                harness.ownership.budgetStateSnapshot().phase,
                "publishSlot == false must reset HalfOpen(probeInFlight = false) instead of livelocking",
            )

            // Trigger another failure while fillerSlot remains tracked (depleted == false) -> probe #2 fails spawn.
            val deadExtra = harness.newSlot(pid = 901L)
            harness.registries.trackedSlots.add(deadExtra)
            harness.ownership.scheduleRecycle(deadExtra, RecycleReason.WORKER_FAILURE)
            assertTrue(probeSpawnFailureTriggered.await(5, TimeUnit.SECONDS))

            // Remove fillerSlot so the scheduled post-probe-failure cooldown retry has capacity and succeeds.
            awaitCondition(Duration.ofSeconds(5), "HalfOpen probe failure exits probeInFlight into Cooldown") {
                harness.ownership.budgetStateSnapshot().phase is RestartCircuitPhase.Cooldown
            }
            assertIs<RestartCircuitPhase.Cooldown>(
                harness.ownership.budgetStateSnapshot().phase,
                "failed HalfOpen probe must exit probeInFlight=true into Cooldown even when not depleted",
            )
            harness.registries.idle.remove(fillerSlot)
            harness.registries.trackedSlots.remove(fillerSlot)

            assertTrue(probePublishedAfterRecovery.await(5, TimeUnit.SECONDS), "pool must recover after probe failure cooldown")
            assertEquals(RestartCircuitPhase.Closed, harness.ownership.budgetStateSnapshot().phase)
        } finally {
            harness.close(*extraSlots.toTypedArray())
        }
    }

    @Test
    fun `WorkerOwnership captures PortalTenantContext in scheduleRecycle and tracks BOOT crash kind`() {
        val budget =
            PortalRestartBudget
                .builder(maxRestarts = 1, window = Duration.ofSeconds(30))
                .maxBootRestarts(1)
                .maxCallRestarts(1)
                .build()
        val harness = newOwnershipHarness(idleCapacity = 2, restartBudget = budget)
        val extraSlots = Collections.synchronizedList(mutableListOf<WorkerSlot>())
        val spawns = AtomicInteger(0)
        val bootFailureCount = CountDownLatch(1)

        harness.nextReplacement = {
            val n = spawns.incrementAndGet()
            if (n == 3) {
                bootFailureCount.countDown()
                throw IllegalStateException("boot spawn failure")
            }
            val slot = harness.newSlot(pid = 2000L + n).also(extraSlots::add)
            AcquiredWorker(slot, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 2000L + n))
        }

        val slotA1 = harness.newSlot(pid = 10L)
        val slotA2 = harness.newSlot(pid = 11L)
        val slotB1 = harness.newSlot(pid = 12L)
        val slotB2 = harness.newSlot(pid = 13L)
        harness.registries.trackedSlots.addAll(listOf(slotA1, slotA2, slotB1))
        try {
            // Tenant A crashes twice: 1st succeeds, 2nd puts tenant-a into Cooldown without tripping global or tenant-b.
            PortalTenantContext.withTenant("tenant-a") { harness.ownership.scheduleRecycle(slotA1, RecycleReason.WORKER_FAILURE) }
            val aRepl = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))
            harness.registries.idle.remove(aRepl)
            PortalTenantContext.withTenant("tenant-a") { harness.ownership.scheduleRecycle(slotA2, RecycleReason.WORKER_FAILURE) }

            awaitCondition(Duration.ofSeconds(5), "tenant-a circuit enters Cooldown") {
                RestartBudgetWindow.phaseFor(harness.ownership.budgetStateSnapshot(), "tenant-a") is RestartCircuitPhase.Cooldown
            }
            assertIs<RestartCircuitPhase.Cooldown>(RestartBudgetWindow.phaseFor(harness.ownership.budgetStateSnapshot(), "tenant-a"))
            assertEquals(RestartCircuitPhase.Closed, harness.ownership.budgetStateSnapshot().phase)

            // Tenant B still replaces immediately despite tenant-a being in Cooldown.
            PortalTenantContext.withTenant("tenant-b") { harness.ownership.scheduleRecycle(slotB1, RecycleReason.WORKER_FAILURE) }
            val bRepl = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))
            assertEquals(2, spawns.get())

            // Next replacement spawn fails -> BOOT attempt is recorded in bootAttempts while bRepl stays alive.
            harness.registries.trackedSlots.add(slotB2)
            harness.ownership.scheduleRecycle(slotB2, RecycleReason.WORKER_FAILURE)
            assertTrue(bootFailureCount.await(5, TimeUnit.SECONDS))
            awaitCondition(Duration.ofSeconds(5), "BOOT attempt recorded on replenishment spawn failure") {
                harness.ownership
                    .budgetStateSnapshot()
                    .bootAttempts
                    .isNotEmpty()
            }
            val bootAttempts = harness.ownership.budgetStateSnapshot().bootAttempts
            assertEquals(1, bootAttempts.size)
            assertTrue(bRepl in harness.registries.trackedSlots)
        } finally {
            harness.close(*extraSlots.toTypedArray())
        }
    }

    private fun newOwnershipHarness(
        idleCapacity: Int,
        restartBudget: PortalRestartBudget,
    ): OwnershipTestHarness {
        val registries = BrokerRegistries(
            idle = ArrayBlockingQueue(idleCapacity),
            trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
            acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
            lifecycleGate = Any(),
            retiringSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        )
        val lifecycle = AtomicReference<ProcessBrokerLifecycle>(ProcessBrokerLifecycle.Running)
        val logger = Logger.getLogger("RestartBudgetWindowTest")
        val cgroups =
            object : PortalCgroupController {
                override fun createAndAttach(
                    root: Path,
                    pid: Long,
                    profile: PortalWorkerProfile,
                ) = error("unused")

                override fun createAndAttachOwned(
                    root: Path,
                    pid: Long,
                    profile: PortalWorkerProfile,
                ) = error("unused")

                override fun verifyTaskCount(
                    handle: PortalCgroupHandle,
                    maxTasks: Int,
                ) = error("unused")

                override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage = PortalCgroupUsage(handle.directory.toString(), null, emptyMap(), null)

                override fun release(handle: PortalCgroupHandle) = Unit
            }
        val destroyer = SlotDestroyer(RealSocketManager, cgroups, registries, logger, onRetiredLifecycle = {})
        lateinit var harness: OwnershipTestHarness
        val ownership = WorkerOwnership(
            policy = PortalBrokerPolicy(
                instanceMode = PortalInstanceMode.STATELESS,
                restartBudget = restartBudget,
                replyBytes = PortalReplyBudget().group(),
            ),
            registries = registries,
            destroyer = destroyer,
            spawnWorkerFn = {
                val acquired = harness.nextReplacement()
                registries.provisionalSlots.add(acquired.slot)
                acquired
            },
            getLifecycle = { lifecycle.get() },
            setLifecycle = { next -> lifecycle.set(next) },
            onStartedLifecycle = { harness.onStarted() },
            logger = logger,
        )
        harness = OwnershipTestHarness(registries, destroyer, ownership)
        return harness
    }

    private class OwnershipTestHarness(
        val registries: BrokerRegistries,
        val destroyer: SlotDestroyer,
        val ownership: WorkerOwnership,
    ) {
        lateinit var nextReplacement: () -> AcquiredWorker
        var onStarted: () -> Unit = {}

        fun newSlot(pid: Long): WorkerSlot {
            val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-rbw-", "portal.sock")
            val server = RealSocketManager.createUnixServer(endpoint.path)
            val client = RealSocketManager.connect(endpoint.path)
            val peer = RealSocketManager.accept(server)
            RealSocketManager.close(client)
            val channel = PortalChannel(peer, RealSocketManager)
            val process =
                object : PortalWorkerLaunchHandle {
                    override val brokerPid: Long = pid
                    override val workerPid: Long = pid
                    override val isolatedIdentity = null
                    override val isAlive: Boolean = false
                    override val output: InputStream = ByteArrayInputStream(byteArrayOf())

                    override fun exitCodeOrNull(): Int? = null

                    override fun terminate(deadline: Deadline?) = Unit

                    override fun awaitExit(
                        timeout: Long,
                        unit: TimeUnit,
                    ): Boolean = true
                }
            val pump = PortalWorkerOutput(ByteArrayInputStream(byteArrayOf()))
            val cgroup = PortalCgroupHandle(endpoint.dir.resolve("cg-$pid"))
            return WorkerSlot(process, channel, server, pump, DirectWorkerResources(endpoint, cgroup, null))
        }

        fun close(vararg extraSlots: WorkerSlot) {
            ownership.maintenance.shutdownNow()
            ownership.maintenance.awaitTermination(5, TimeUnit.SECONDS)
            extraSlots.forEach { slot -> destroyer.destroySlot(slot) }
        }
    }
}
