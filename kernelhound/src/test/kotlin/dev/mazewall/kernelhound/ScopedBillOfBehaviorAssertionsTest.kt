@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.api

import dev.mazewall.profiler.api.NetworkEndpoint
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ScopedBillOfBehaviorAssertionsTest {
    private val key1 = SocketIdentity(1L, 10L)
    private val key2 = SocketIdentity(2L, 20L)
    private val attr = CallAttribution.JfrStackTrace("main", listOf("com.example.App.run:42"))

    @Test
    fun `assertNoTcp fails on TcpTransfer VanishedSocket and IoUringActivity`() {
        val empty = ScopedBillOfBehavior("empty", emptyList())
        empty.assertNoTcp()

        assertThrows<SbobAssertionError> {
            ScopedBillOfBehavior("tx", listOf(SbobEffect.TcpTransfer("127.0.0.1", 5432, 10L, key1, attr))).assertNoTcp()
        }
        assertThrows<SbobAssertionError> {
            ScopedBillOfBehavior("vanish", listOf(SbobEffect.VanishedSocket("127.0.0.1", 5432, key1))).assertNoTcp()
        }
        assertThrows<SbobAssertionError> {
            ScopedBillOfBehavior("uring", listOf(SbobEffect.IoUringActivity(7, IoUringActivityKind.PRE_EXISTING_FD))).assertNoTcp()
        }
    }

    @Test
    fun `assertOnlyTcpTo matches loopback and compressed IPv6 and rejects mismatches`() {
        val sbob = ScopedBillOfBehavior(
            scopeName = "tx",
            effects = listOf(SbobEffect.TcpTransfer("127.0.0.1", 5432, 64L, key1, attr)),
        )
        sbob.assertOnlyTcpTo("localhost", 5432)
        sbob.assertOnlyTcpTo("127.0.1.1", 5432)
        sbob.assertOnlyTcpTo("::1", 5432)
        sbob.assertOnlyTcpTo("::ffff:127.0.0.1", 5432)
        assertThrows<SbobAssertionError> { sbob.assertOnlyTcpTo("10.0.0.1", 5432) }
        assertThrows<SbobAssertionError> { sbob.assertOnlyTcpTo("127.0.0.1", 5433) }
        assertThrows<IllegalArgumentException> { sbob.assertOnlyTcpTo("127.0.0.1", 0) }

        val v6 = ScopedBillOfBehavior(
            scopeName = "v6",
            effects = listOf(SbobEffect.TcpTransfer("2001:db8:0:0:0:0:0:1", 5432, 64L, key1, attr)),
        )
        v6.assertOnlyTcpTo("2001:db8::1", 5432)
        assertThrows<SbobAssertionError> { v6.assertOnlyTcpTo("2001:db8::2", 5432) }

        assertThrows<SbobAssertionError> {
            ScopedBillOfBehavior("vanish", listOf(SbobEffect.VanishedSocket("127.0.0.1", 5432, key1)))
                .assertOnlyTcpTo("127.0.0.1", 5432)
        }
        assertThrows<SbobAssertionError> {
            ScopedBillOfBehavior("uring", listOf(SbobEffect.IoUringActivity(4, IoUringActivityKind.PRE_EXISTING_FD)))
                .assertOnlyTcpTo("127.0.0.1", 5432)
        }
    }

    @Test
    fun `assertOnly and assertNone enforce predicates`() {
        val sbob = ScopedBillOfBehavior(
            scopeName = "pred",
            effects = listOf(SbobEffect.TcpTransfer("127.0.0.1", 5432, 16L, key1, CallAttribution.NativeOrUnmatched)),
        )
        sbob.assertOnly { it is SbobEffect.TcpTransfer }
        sbob.assertNone { it is SbobEffect.VanishedSocket }
        assertThrows<SbobAssertionError> { sbob.assertOnly { it is SbobEffect.VanishedSocket } }
        assertThrows<SbobAssertionError> { sbob.assertNone { it is SbobEffect.TcpTransfer } }
    }

    @Test
    fun `assertMaxActiveSockets counts distinct sockets vanished sockets and ephemeral entries`() {
        val twoSockets = ScopedBillOfBehavior(
            scopeName = "pool",
            effects = listOf(
                SbobEffect.TcpTransfer("127.0.0.1", 5432, 10L, key1, attr),
                SbobEffect.TcpTransfer("127.0.0.1", 5432, 20L, key1, attr), // Same key counted once
                SbobEffect.VanishedSocket("127.0.0.1", 5432, key2),
            ),
        )
        twoSockets.assertMaxActiveSockets(5432, max = 2)
        val err = assertThrows<SbobAssertionError> { twoSockets.assertMaxActiveSockets(5432, max = 1) }
        assertTrue(err.message.orEmpty().contains("observed 2"))
        assertThrows<IllegalArgumentException> { twoSockets.assertMaxActiveSockets(5432, max = -1) }
        assertThrows<IllegalArgumentException> { twoSockets.assertMaxActiveSockets(70000, max = 1) }

        val ephemeralPair = ScopedBillOfBehavior(
            scopeName = "eph",
            effects = listOf(
                SbobEffect.TcpTransfer("127.0.0.1", 5432, 10L, SocketIdentity(0L, 0L), attr),
                SbobEffect.TcpTransfer("127.0.0.1", 5432, 12L, SocketIdentity(0L, 0L), attr),
            ),
        )
        assertThrows<SbobAssertionError> { ephemeralPair.assertMaxActiveSockets(5432, max = 1) }
    }

    @Test
    fun `ScopeOptions builder copies sets defensively and value types implement equality`() {
        val mutable = mutableSetOf(NetworkEndpoint("127.0.0.1", 5432))
        val options = ScopeOptions
            .builder()
            .excludedEndpoints(mutable)
            .excludeEndpoint(NetworkEndpoint("127.0.0.1", 6379))
            .vanishedSocketPolicy(VanishedSocketPolicy.JFR_DISAMBIGUATED)
            .detectEphemeralViaJfr(true)
            .excludeInJvmListeningSockets(false)
            .build()
        mutable.clear()
        assertEquals(2, options.excludedEndpoints.size)
        assertThrows<UnsupportedOperationException> {
            (options.excludedEndpoints as MutableSet<NetworkEndpoint>).add(NetworkEndpoint("10.0.0.1", 80))
        }
        assertNotEquals(options, ScopeOptions.defaults())

        val s1 = ScopedBillOfBehavior("s", listOf(SbobEffect.TcpTransfer("127.0.0.1", 5432, 5L, key1, attr)))
        val s2 = ScopedBillOfBehavior("s", listOf(SbobEffect.TcpTransfer("127.0.0.1", 5432, 5L, key1, attr)))
        assertEquals(s1, s2)
        assertEquals(s1.hashCode(), s2.hashCode())
    }

    @Test
    fun `resolveVanishedSockets fails closed on live host-port collision and disambiguates distinct endpoints`() {
        val collided = SbobEffect.VanishedSocket("127.0.0.1", 5432, SocketIdentity(1L, 10L))
        val distinct = SbobEffect.VanishedSocket("127.0.0.1", 6379, SocketIdentity(2L, 20L))
        val liveTransfer = SbobEffect.TcpTransfer("127.0.0.1", 5432, 100L, SocketIdentity(3L, 30L), attr)
        val now = java.time.Instant.now()
        val dump =
            dev.mazewall.kernelhound.internal.scoped.JfrWindowDump(
                events =
                    listOf(
                        dev.mazewall.kernelhound.internal.scoped
                            .JfrSocketWriteEvent(now, now, "127.0.0.1", 5432, 100L, "t1", listOf("App.f:1")),
                        dev.mazewall.kernelhound.internal.scoped
                            .JfrSocketWriteEvent(now, now, "127.0.0.1", 6379, 42L, "t2", listOf("Cache.g:2")),
                    ),
                ringWrapped = false,
            )
        val resolved =
            dev.mazewall.kernelhound.internal.scoped.ScopedEffectAttributor.resolveVanishedSockets(
                vanished = listOf(collided, distinct),
                dump = dump,
                ringWrapped = false,
                policy = VanishedSocketPolicy.JFR_DISAMBIGUATED,
                liveTransfers = listOf(liveTransfer),
            )
        assertEquals(2, resolved.size)
        assertEquals(collided, resolved[0])
        val disambiguated = resolved[1] as SbobEffect.TcpTransfer
        assertEquals(6379, disambiguated.remotePort)
        assertEquals(42L, disambiguated.bytesDelta)
    }
}
