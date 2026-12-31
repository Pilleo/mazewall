package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalBrokerOwnership
import dev.mazewall.portal.internal.PortalOwnershipEvent
import dev.mazewall.portal.internal.PortalOwnershipPhase
import dev.mazewall.portal.internal.PortalRuntimeOwnershipLifecycle
import dev.mazewall.portal.internal.PortalStatefulAdmission
import dev.mazewall.portal.internal.StatefulGroupEvent
import dev.mazewall.portal.internal.StatefulGroupPhase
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

    @Test
    fun `retireGroup during startup never publishes a closed broker and retires resource once`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val inStart = CountDownLatch(1)
        val resourceClosed = CountDownLatch(1)
        val allowStartReturn = CountDownLatch(1)
        val firstCloses = AtomicInteger()
        val replacementCloses = AtomicInteger()
        val firstResource = AutoCloseable {
            firstCloses.incrementAndGet()
            resourceClosed.countDown()
        }
        val replacementResource = AutoCloseable { replacementCloses.incrementAndGet() }

        Executors.newFixedThreadPool(3).use { threads ->
            val joinerResult = java.util.concurrent.CompletableFuture<Throwable?>()
            val joiner =
                Thread.ofPlatform().unstarted {
                    val caught = runCatching {
                        owner.acquire("group", { error("joiner must attach to the existing entry") }) {}
                    }.exceptionOrNull()
                    joinerResult.complete(caught)
                }
            try {
                val acquisition = threads.submit<AutoCloseable> {
                    owner.acquire("group", { firstResource }) {
                        inStart.countDown()
                        check(allowStartReturn.await(5, TimeUnit.SECONDS))
                    }
                }
                assertTrue(inStart.await(5, TimeUnit.SECONDS))
                joiner.start()
                val joinDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (joiner.state != Thread.State.WAITING && !joinerResult.isDone && System.nanoTime() < joinDeadline) {
                    Thread.onSpinWait()
                }
                assertEquals(Thread.State.WAITING, joiner.state, "joiner must be waiting on entry.ready")

                val reset = threads.submit { owner.retireGroup("group") }
                assertTrue(resourceClosed.await(5, TimeUnit.SECONDS))
                assertNull(owner.ready("group"))

                // Concurrent caller after retireGroup popped the group must receive a fresh broker, never the retiring one.
                val replacement = owner.acquire("group", { replacementResource }) {}
                assertSame(replacementResource, replacement)
                assertEquals(0, replacementCloses.get())

                // Even when start() completes normally after close(), create() must reject ready publication.
                allowStartReturn.countDown()
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { acquisition.get(5, TimeUnit.SECONDS) }
                assertTrue(failure.cause is PortalIsolationException, "unexpected cause: ${failure.cause}")
                val joinerFailure = joinerResult.get(5, TimeUnit.SECONDS)
                assertTrue(joinerFailure is PortalIsolationException, "unexpected joiner cause: $joinerFailure")
                reset.get(5, TimeUnit.SECONDS)
                assertEquals(1, firstCloses.get())
                assertEquals(0, owner.retiringCount())
                assertSame(replacementResource, owner.ready("group"))
            } finally {
                allowStartReturn.countDown()
                joiner.join(5_000L)
            }
        }
        owner.retire()
        assertEquals(1, firstCloses.get())
        assertEquals(1, replacementCloses.get())
        assertEquals(0, owner.retiringCount())
    }

    @Test
    fun `retireGroup before factory returns prevents start and retires late resource cleanly`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val inFactory = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val starts = AtomicInteger()
        val closes = AtomicInteger()

        Executors.newFixedThreadPool(2).use { threads ->
            try {
                val acquisition = threads.submit<AutoCloseable> {
                    owner.acquire("group", {
                        inFactory.countDown()
                        check(releaseFactory.await(5, TimeUnit.SECONDS))
                        AutoCloseable { closes.incrementAndGet() }
                    }) {
                        starts.incrementAndGet()
                    }
                }
                assertTrue(inFactory.await(5, TimeUnit.SECONDS))
                val reset = threads.submit { owner.retireGroup("group") }
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (owner.isGroupActive("group") && System.nanoTime() < deadline) {
                    Thread.yield()
                }
                assertFalse(owner.isGroupActive("group"))
                assertEquals(1, owner.retiringCount())
                assertFalse(reset.isDone)
                releaseFactory.countDown()

                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { acquisition.get(5, TimeUnit.SECONDS) }
                assertTrue(failure.cause is PortalIsolationException, "unexpected cause: ${failure.cause}")
                reset.get(5, TimeUnit.SECONDS)
                assertEquals(0, starts.get())
                assertEquals(1, closes.get())
                assertEquals(0, owner.retiringCount())
            } finally {
                releaseFactory.countDown()
            }
        }
    }

    @Test
    fun `full runtime retire awaits and retires entry still in flight in retireGroup`() {
        val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
        val inFactory = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val closes = AtomicInteger()

        Executors.newFixedThreadPool(3).use { threads ->
            try {
                val acquisition = threads.submit<AutoCloseable> {
                    owner.acquire("group", {
                        inFactory.countDown()
                        check(releaseFactory.await(5, TimeUnit.SECONDS))
                        AutoCloseable { closes.incrementAndGet() }
                    }) {}
                }
                assertTrue(inFactory.await(5, TimeUnit.SECONDS))
                val reset = threads.submit { owner.retireGroup("group") }
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (owner.isGroupActive("group") && System.nanoTime() < deadline) {
                    Thread.yield()
                }
                assertFalse(owner.isGroupActive("group"))
                assertEquals(1, owner.retiringCount())
                assertFalse(reset.isDone)

                val fullRetire = threads.submit { owner.retire() }
                val closeDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (owner.isAccepting() && System.nanoTime() < closeDeadline) Thread.yield()
                assertFalse(owner.isAccepting())
                assertFalse(fullRetire.isDone)

                releaseFactory.countDown()
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { acquisition.get(5, TimeUnit.SECONDS) }
                assertTrue(
                    failure.cause is PortalIsolationException || failure.cause is PortalRuntimeClosedException,
                    "unexpected cause: ${failure.cause}",
                )
                reset.get(5, TimeUnit.SECONDS)
                fullRetire.get(5, TimeUnit.SECONDS)
                assertEquals(1, closes.get())
                assertEquals(0, owner.retiringCount())
            } finally {
                releaseFactory.countDown()
            }
        }
    }
}
