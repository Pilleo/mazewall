package io.mazewall.portal

import io.mazewall.portal.internal.PortalBrokerOwnership
import io.mazewall.portal.internal.PortalOwnershipEvent
import io.mazewall.portal.internal.PortalOwnershipPhase
import io.mazewall.portal.internal.PortalRuntimeOwnershipLifecycle
import io.mazewall.portal.internal.PortalStatefulAdmission
import io.mazewall.portal.internal.StatefulGroupEvent
import io.mazewall.portal.internal.StatefulGroupPhase
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalBrokerOwnershipTest {
    @Test
    fun `close cancels an already owned startup and refuses ready publication`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val starting = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val closes = AtomicInteger()
        Executors.newSingleThreadExecutor().use { thread ->
            val acquisition = thread.submit {
                owner.acquire("group", {
                    AutoCloseable {
                    closes.incrementAndGet()
                    stopped.countDown()
                }
                }) {
                    starting.countDown()
                    check(stopped.await(5, TimeUnit.SECONDS))
                }
            }
            check(starting.await(5, TimeUnit.SECONDS))
            owner.retire()
            assertFailsWith<java.util.concurrent.ExecutionException> { acquisition.get(5, TimeUnit.SECONDS) }
            assertEquals(1, closes.get())
        }
    }

    @Test
    fun `fatal rollback failure is not downgraded beneath ordinary startup failure`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val ordinary = IOException("startup failure")
        val fatal = AssertionError("rollback fatal")
        val calls = AtomicInteger()
        val failure = assertFailsWith<AssertionError> {
            owner.acquire("group", { AutoCloseable { if (calls.incrementAndGet() == 1) throw fatal } }) { throw ordinary }
        }
        assertTrue(failure === fatal)
        assertTrue(fatal.suppressed.any { it === ordinary })
        assertNull(owner.ready("group"))
        val joined = assertFailsWith<AssertionError> {
            owner.acquire("group", { error("the failed owner must remain registered") }) {}
        }
        assertSame(fatal, joined)
        owner.retire()
        owner.retire()
        assertEquals(2, calls.get())
    }

    @Test
    fun `close joins pending acquisition and prevents late startup publication`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val acquired = CountDownLatch(1)
        val release = CountDownLatch(1)
        val starts = AtomicInteger()
        val closes = AtomicInteger()
        Executors.newFixedThreadPool(2).use { threads ->
            try {
                val acquisition = threads.submit {
                    owner.acquire("group", {
                        acquired.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        AutoCloseable { closes.incrementAndGet() }
                    }) { starts.incrementAndGet() }
                }
                check(acquired.await(5, TimeUnit.SECONDS))
                val closing = threads.submit { owner.retire() }
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (owner.isAccepting() && System.nanoTime() < deadline) Thread.yield()
                assertFalse(owner.isAccepting())
                assertFalse(closing.isDone)
                release.countDown()
                assertFailsWith<java.util.concurrent.ExecutionException> { acquisition.get(5, TimeUnit.SECONDS) }
                closing.get(5, TimeUnit.SECONDS)
                assertEquals(0, starts.get())
                assertEquals(1, closes.get())
                assertFailsWith<PortalRuntimeClosedException> { owner.acquire("other", { AutoCloseable {} }) {} }
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `failed cleanup retains owner and retry finishes without false closed state`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val attempts = AtomicInteger()
        owner.acquire("group", { AutoCloseable { if (attempts.incrementAndGet() == 1) throw IOException("close-before-native-dispatch") } }) {}
        assertFailsWith<IOException> { owner.retire() }
        assertFalse(owner.isAccepting())
        owner.retire()
        owner.retire()
        assertEquals(2, attempts.get())
    }

    @Test
    fun `lost state cannot reopen on a delayed completion event`() {
        assertEquals(StatefulGroupPhase.STATE_LOST, PortalStatefulAdmission.evaluate(StatefulGroupPhase.STATE_LOST, StatefulGroupEvent.COMPLETED))
        assertEquals(PortalOwnershipPhase.CLOSED, PortalRuntimeOwnershipLifecycle.evaluate(PortalOwnershipPhase.CLOSED, PortalOwnershipEvent.CLOSE_FAILED))
    }

    @Test
    fun `startup fatal identity survives resource retirement`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val fatal = AssertionError("startup fatal")
        val closes = AtomicInteger()
        val failure = assertFailsWith<AssertionError> {
            owner.acquire("group", { AutoCloseable { closes.incrementAndGet() } }) { throw fatal }
        }
        assertTrue(failure === fatal)
        owner.retire()
        assertEquals(1, closes.get())
    }

    @Test
    fun `error during close leaves failed state and allows subsequent close retry`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val fatal = AssertionError("close-fatal")
        val attempts = AtomicInteger()
        owner.acquire("group", {
            AutoCloseable {
                if (attempts.incrementAndGet() == 1) throw fatal
            }
        }) {}
        val firstFailure = assertFailsWith<AssertionError> { owner.retire() }
        assertSame(fatal, firstFailure)
        assertFalse(owner.isAccepting())
        // Subsequent close retries cleanup instead of returning silently from a stuck Closing state.
        owner.retire()
        assertEquals(2, attempts.get())
    }

    @Test
    fun `multiple failures during close preserve both primary and suppressed causes`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val firstFailure = IllegalStateException("first-close-failure")
        val secondFailure = AssertionError("second-close-fatal")
        owner.acquire("group-a", { AutoCloseable { throw firstFailure } }) {}
        owner.acquire("group-b", { AutoCloseable { throw secondFailure } }) {}
        val thrown = assertFailsWith<Throwable> { owner.retire() }
        assertFalse(owner.isAccepting())
        val allCauses = listOf(thrown) + thrown.suppressed.toList()
        assertTrue(firstFailure in allCauses)
        assertTrue(secondFailure in allCauses)
    }
}
