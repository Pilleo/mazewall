package io.mazewall.portal

import io.mazewall.portal.internal.RestartBudgetDecision
import io.mazewall.portal.internal.RestartBudgetWindow
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class RestartBudgetWindowTest {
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
}
