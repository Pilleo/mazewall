package io.mazewall.profiler.internal.testing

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
