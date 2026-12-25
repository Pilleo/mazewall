package io.mazewall.portal

import io.mazewall.portal.internal.PortalReplacementDecision
import io.mazewall.portal.internal.PortalReplacementMachine
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class PortalReplacementMachineTest {
    @Test
    fun `rejects invalid limits and windows`() {
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(-1, Duration.ofSeconds(1)) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ofNanos(-1)) }
        assertFailsWith<IllegalArgumentException> { PortalRestartBudget(1, Duration.ofSeconds(Long.MAX_VALUE)) }
    }

    @Test
    fun `attempts expire at the exact monotonic window boundary`() {
        val budget = PortalRestartBudget(1, Duration.ofNanos(10))
        val first = assertIs<PortalReplacementDecision.Allowed>(
            PortalReplacementMachine.request(budget, emptyList(), Long.MAX_VALUE - 4),
        )
        assertEquals(
            PortalReplacementDecision.CooldownUntil(Long.MIN_VALUE + 5),
            PortalReplacementMachine.request(budget, first.attempts, Long.MIN_VALUE + 4),
        )
        val now = Long.MIN_VALUE + 5
        val next = assertIs<PortalReplacementDecision.Allowed>(PortalReplacementMachine.request(budget, first.attempts, now))
        assertEquals(listOf(now), next.attempts)
        assertEquals(
            PortalReplacementDecision.CooldownUntil(15L),
            PortalReplacementMachine.request(PortalRestartBudget(2, Duration.ofNanos(10)), listOf(1L, 5L, 8L), 9L),
        )
        assertEquals(
            PortalReplacementDecision.Exhausted,
            PortalReplacementMachine.request(PortalRestartBudget(0, budget.window), emptyList(), now),
        )
    }
}
