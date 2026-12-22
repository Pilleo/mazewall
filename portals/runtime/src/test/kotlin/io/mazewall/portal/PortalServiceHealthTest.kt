package io.mazewall.portal

import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class PortalServiceHealthTest {
    @ParameterizedTest(name = "PortalServiceHealth supports value semantics for {0}")
    @EnumSource(PortalServiceHealthState::class)
    fun `PortalServiceHealth supports properties copy destructuring equality and toString`(state: PortalServiceHealthState) {
        val lifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, pid = 123L, detail = "ready")
        val health = PortalServiceHealth(
            isolationGroup = "grp-a",
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            state = state,
            policyProfile = "restricted",
            workerProfile = null,
            cgroupUsage = emptyList(),
            lastWorkerLifecycle = lifecycle,
            workerPids = listOf(123L),
            lastInvocation = null,
        )
        val (grp, mode, st, profile, workerProfile, cgroupUsage, lastLifecycle, pids, lastInvocation) = health
        assertEquals("grp-a", grp)
        assertEquals(PortalInstanceMode.STATEFUL_SINGLETON, mode)
        assertEquals(state, st)
        assertEquals("restricted", profile)
        assertEquals(null, workerProfile)
        assertEquals(emptyList(), cgroupUsage)
        assertEquals(lifecycle, lastLifecycle)
        assertEquals(listOf(123L), pids)
        assertEquals(null, lastInvocation)

        val same = health.copy()
        assertEquals(health, same)
        assertEquals(health.hashCode(), same.hashCode())
        assertNotEquals(health, health.copy(isolationGroup = "grp-b"))
        assertTrue(health.toString().contains("grp-a"))
        assertTrue(health.toString().contains(state.name))
    }

    @ParameterizedTest(name = "PortalWorkerLifecycle supports value semantics for {0}")
    @EnumSource(PortalWorkerLifecycleState::class)
    fun `PortalWorkerLifecycle supports properties copy destructuring equality and toString`(state: PortalWorkerLifecycleState) {
        val pid = if (state == PortalWorkerLifecycleState.STARTED) 42L else null
        val lifecycle = PortalWorkerLifecycle(state = state, pid = pid, detail = "detail-$state")
        val (s, p, d) = lifecycle
        assertEquals(state, s)
        assertEquals(pid, p)
        assertEquals("detail-$state", d)

        val copy = lifecycle.copy()
        assertEquals(lifecycle, copy)
        assertEquals(lifecycle.hashCode(), copy.hashCode())
        assertNotEquals(lifecycle, lifecycle.copy(detail = "other"))
        assertTrue(lifecycle.toString().contains(state.name))
    }

    @ParameterizedTest(name = "STARTED lifecycle rejects invalid pid {0}")
    @MethodSource("invalidStartedPids")
    fun `STARTED worker lifecycle rejects null zero or negative pid`(pid: Long?) {
        val failure = assertFailsWith<IllegalArgumentException> {
            PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, pid = pid)
        }
        assertTrue(failure.message.orEmpty().contains("positive pid"), failure.message)
    }

    private companion object {
        @JvmStatic
        fun invalidStartedPids(): Stream<Long?> = Stream.of(null, 0L, -5L)
    }
}
