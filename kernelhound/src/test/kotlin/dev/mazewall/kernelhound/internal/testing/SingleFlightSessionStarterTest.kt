package dev.mazewall.kernelhound.internal.testing

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CompletionException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class SingleFlightSessionStarterTest {
    @Test
    fun `joiner completes exceptionally and does not hang when onDiscard throws non-fatal exception`() {
        val factoryEntered = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val discardFailure = IllegalArgumentException("discard boom")
        val starter =
            SingleFlightSessionStarter<String>(
                lifecycleLock = Any(),
                lifecycleGate = RuntimeLifecycleGate(),
                sessionRef = AtomicReference(),
                onDiscard = { throw discardFailure },
            )
        val starterFailure = AtomicReference<Throwable?>()
        val joinerFailure = AtomicReference<Throwable?>()
        val starterThread =
            Thread.ofPlatform().start {
                try {
                    starter.ensureStarted {
                        factoryEntered.countDown()
                        check(releaseFactory.await(5, TimeUnit.SECONDS))
                        "session"
                    }
                } catch (t: Throwable) {
                    starterFailure.set(t)
                }
            }
        assertTrue(factoryEntered.await(5, TimeUnit.SECONDS))

        val joinerStarted = CountDownLatch(1)
        val joinerThread =
            Thread.ofPlatform().start {
                joinerStarted.countDown()
                try {
                    starter.ensureStarted { error("joiner must not invoke factory") }
                } catch (t: Throwable) {
                    joinerFailure.set(t)
                }
            }
        assertTrue(joinerStarted.await(5, TimeUnit.SECONDS))
        awaitParked(joinerThread)
        starter.beginShutdown()
        releaseFactory.countDown()

        starterThread.join(5000)
        joinerThread.join(5000)

        val ownerErr = starterFailure.get()
        assertInstanceOf(IllegalStateException::class.java, ownerErr)
        assertTrue(ownerErr!!.suppressed.contains(discardFailure))

        val joinErr = joinerFailure.get()
        assertInstanceOf(CompletionException::class.java, joinErr)
        assertSame(ownerErr, joinErr!!.cause)
    }

    @Test
    fun `joiner receives promoted fatal Error when onDiscard throws Error`() {
        val factoryEntered = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val fatal = LinkageError("discard linkage")
        val starter =
            SingleFlightSessionStarter<String>(
                lifecycleLock = Any(),
                lifecycleGate = RuntimeLifecycleGate(),
                sessionRef = AtomicReference(),
                onDiscard = { throw fatal },
            )
        val starterFailure = AtomicReference<Throwable?>()
        val joinerFailure = AtomicReference<Throwable?>()
        val starterThread =
            Thread.ofPlatform().start {
                try {
                    starter.ensureStarted {
                        factoryEntered.countDown()
                        check(releaseFactory.await(5, TimeUnit.SECONDS))
                        "session"
                    }
                } catch (t: Throwable) {
                    starterFailure.set(t)
                }
            }
        assertTrue(factoryEntered.await(5, TimeUnit.SECONDS))

        val joinerStarted = CountDownLatch(1)
        val joinerThread =
            Thread.ofPlatform().start {
                joinerStarted.countDown()
                try {
                    starter.ensureStarted { error("joiner must not invoke factory") }
                } catch (t: Throwable) {
                    joinerFailure.set(t)
                }
            }
        assertTrue(joinerStarted.await(5, TimeUnit.SECONDS))
        awaitParked(joinerThread)
        starter.beginShutdown()
        releaseFactory.countDown()

        starterThread.join(5000)
        joinerThread.join(5000)

        assertSame(fatal, starterFailure.get())
        assertEquals(1, starterFailure.get()!!.suppressed.size)
        val joinErr = joinerFailure.get()
        assertInstanceOf(CompletionException::class.java, joinErr)
        assertSame(fatal, joinErr!!.cause)
    }

    @Test
    fun `beginShutdownIfStarted leaves gate usable when NotStarted and is idempotent across live and repeated calls`() {
        val gate = RuntimeLifecycleGate()
        val sessionRef = AtomicReference<String?>()
        val starter =
            SingleFlightSessionStarter(
                lifecycleLock = Any(),
                lifecycleGate = gate,
                sessionRef = sessionRef,
                onDiscard = {},
            )

        assertTrue(starter.beginShutdownIfStarted() is SingleFlightSessionStarter.ShutdownAttempt.NotStarted)
        gate.ensureUsable()

        assertEquals("live-session", starter.ensureStarted { "live-session" })
        val first = starter.beginShutdownIfStarted()
        assertInstanceOf(SingleFlightSessionStarter.ShutdownAttempt.Started::class.java, first)
        val started = first as SingleFlightSessionStarter.ShutdownAttempt.Started
        assertEquals("live-session", started.session)
        starter.completeShutdown(started)

        assertTrue(starter.beginShutdownIfStarted() is SingleFlightSessionStarter.ShutdownAttempt.AlreadyHandled)
        val failure =
            org.junit.jupiter.api.assertThrows<IllegalStateException> {
                gate.ensureUsable()
            }
        assertTrue(failure.message.orEmpty().contains("resetToIdle()"))
    }

    @Test
    fun `beginShutdownIfStarted returns Started(null) mid-startup and discards in-flight session`() {
        val factoryEntered = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val discarded = AtomicReference<String?>()
        val gate = RuntimeLifecycleGate()
        val starter =
            SingleFlightSessionStarter<String>(
                lifecycleLock = Any(),
                lifecycleGate = gate,
                sessionRef = AtomicReference(),
                onDiscard = { discarded.set(it) },
            )
        val failure = AtomicReference<Throwable?>()
        val starterThread =
            Thread.ofPlatform().start {
                try {
                    starter.ensureStarted {
                        factoryEntered.countDown()
                        check(releaseFactory.await(5, TimeUnit.SECONDS))
                        "late-session"
                    }
                } catch (t: Throwable) {
                    failure.set(t)
                }
            }
        assertTrue(factoryEntered.await(5, TimeUnit.SECONDS))

        val attempt = starter.beginShutdownIfStarted()
        assertInstanceOf(SingleFlightSessionStarter.ShutdownAttempt.Started::class.java, attempt)
        assertEquals(null, (attempt as SingleFlightSessionStarter.ShutdownAttempt.Started).session)

        releaseFactory.countDown()
        starterThread.join(5_000)

        assertEquals("late-session", discarded.get())
        assertInstanceOf(IllegalStateException::class.java, failure.get())
        org.junit.jupiter.api
            .assertThrows<IllegalStateException> { gate.ensureUsable() }
    }

    private fun awaitParked(thread: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            when (thread.state) {
                Thread.State.WAITING, Thread.State.TIMED_WAITING, Thread.State.BLOCKED -> return
                else -> Thread.onSpinWait()
            }
        }
        error("Timed out waiting for thread ${thread.name} to park (state=${thread.state})")
    }
}
