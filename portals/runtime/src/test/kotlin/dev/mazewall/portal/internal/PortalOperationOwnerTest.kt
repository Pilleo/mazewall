package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalRuntimeLimits
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class PortalOperationOwnerTest {
    @Test
    fun `high contention single permit dispatch completes all invocations without lost wakeup`() {
        val workers = 1
        val total = 128
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(workers = workers, maxAdmissions = total))
        val completed = AtomicInteger(0)
        val firstError = AtomicReference<Throwable?>()
        val start = CountDownLatch(1)
        val done = CountDownLatch(total)
        val submitters =
            List(8) { threadIdx ->
                Thread.ofPlatform().start {
                    assertTrue(start.await(5, TimeUnit.SECONDS))
                    val perThread = total / 8
                    repeat(perThread) { i ->
                        val expected = threadIdx * perThread + i
                        val handle =
                            owner.submit(
                                Callable {
                                    PortalInvocationRetirement.dispatched(identity)
                                    expected
                                },
                            )
                        handle.result().whenComplete { value, error ->
                            if (error != null) {
                                firstError.compareAndSet(null, error)
                            } else if (value == expected) {
                                completed.incrementAndGet()
                            }
                            done.countDown()
                        }
                    }
                }
            }
        start.countDown()
        submitters.forEach { it.join(5000) }
        assertTrue(done.await(10, TimeUnit.SECONDS), "Expected all $total invocations to complete without lost wakeup")
        assertEquals(total, completed.get()) { "First error: ${firstError.get()}" }
        owner.stop()
        assertTrue(owner.await(Deadline.afterMillis(5000)))
    }
}
