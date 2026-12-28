package io.mazewall.portal

import io.mazewall.portal.internal.RestartBudgetDecision
import io.mazewall.portal.internal.RestartBudgetState
import io.mazewall.portal.internal.RestartBudgetWindow
import io.mazewall.portal.internal.RestartCircuitPhase
import io.mazewall.portal.internal.RestartCrashKind
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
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
}
