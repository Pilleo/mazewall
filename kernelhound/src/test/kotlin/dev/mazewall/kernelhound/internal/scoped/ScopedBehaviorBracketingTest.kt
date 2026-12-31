@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.kernelhound.api.ScopeOptions
import dev.mazewall.kernelhound.api.VanishedSocketPolicy
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ScopedBehaviorBracketingTest {
    @Test
    fun `beginScope and end invoke TCP_INFO snapshots cleanly around workload`() {
        val events = mutableListOf<String>()
        val sensor =
            TcpConservationSensor(
                fdDirProvider = {
                    events += "snapshot"
                    emptyArray()
                },
            )
        val engine = ScopedBehaviorEngine(isLinux = { true }, sensor = sensor)
        val options =
            ScopeOptions
                .builder()
                .vanishedSocketPolicy(VanishedSocketPolicy.FAIL_CLOSED)
                .detectEphemeralViaJfr(false)
                .excludeInJvmListeningSockets(false)
                .build()
        val handle = engine.beginScope("bracketing-test", options)
        events += "workload"
        val bob = handle.end()
        assertEquals("bracketing-test", bob.scopeName)
        assertEquals(listOf("snapshot", "snapshot", "workload", "snapshot"), events)
    }

    @Test
    fun `end releases scope even when after snapshot throws`() {
        var calls = 0
        val sensor =
            TcpConservationSensor(
                fdDirProvider = {
                    calls++
                    if (calls == 3) {
                        throw IOException("after snapshot failed")
                    }
                    emptyArray()
                },
            )
        val engine = ScopedBehaviorEngine(isLinux = { true }, sensor = sensor)
        val options =
            ScopeOptions
                .builder()
                .vanishedSocketPolicy(VanishedSocketPolicy.FAIL_CLOSED)
                .detectEphemeralViaJfr(false)
                .excludeInJvmListeningSockets(false)
                .build()
        val handle = engine.beginScope("after-throw-test", options)
        assertFailsWith<IOException> { handle.end() }
        assertTrue(calls == 3)
        assertFailsWith<IllegalStateException> { handle.end() }
    }
}
