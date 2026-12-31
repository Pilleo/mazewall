package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class SocketHelperPrewarmTest {
    @Test
    fun `confined reservation spends exactly one prewarmed slot and failed reap remains retryable`() {
        val created = AtomicInteger()
        val closes = AtomicInteger()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val seen = AtomicReference<ConfinedHelperJob>()
        val reapFailure = IllegalStateException("controlled physical reap failure")
        val pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            created.incrementAndGet()
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy operation in confined pool")

                override fun runConfined(exchange: ConfinedHelperJob) {
                    seen.set(exchange)
                    entered.countDown()
                    check(release.await(2, TimeUnit.SECONDS))
                }

                override fun retire() {
                    if (closes.incrementAndGet() == 1) throw reapFailure
                }
            }
        }
        try {
            val manifest = ConfinedHelperTestData.manifest()
            val deadline = ConfinedDeadline(100)
            assertThrows(IllegalStateException::class.java) { pool.reserveConfined(manifest, deadline) }
            assertThrows(IllegalStateException::class.java) { pool.session() }
            pool.prewarm()
            assertEquals(1, created.get())
            val session = pool.reserveConfined(manifest, deadline)
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            assertEquals(ConfinedDelivery.Relay, seen.get().delivery)
            assertThrows(IllegalStateException::class.java) { pool.reserveConfined(manifest, deadline) }
            session.cancel()
            assertTrue(seen.get().cancelled)
            release.countDown()
            assertThrows(IllegalStateException::class.java) { session.retire() }
            assertFalse(session.confinedRetired)
            assertEquals(1, closes.get())
            session.retire()
            assertTrue(session.confinedRetired)
            assertEquals(2, closes.get())
            assertThrows(IllegalStateException::class.java) { pool.reserveConfined(manifest, deadline) }
            assertEquals(1, created.get())
        } finally {
            release.countDown()
            pool.retire()
        }
    }

    @Test
    fun `prewarm owns every child before returning and shutdown closes each once`() {
        val starts = AtomicInteger()
        val closes = AtomicInteger()
        SocketHelperPool(3, 1) {
            starts.incrementAndGet()
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("prewarm must not perform an operation")

                override fun retire() {
                    closes.incrementAndGet()
                }
            }
        }.retireAfter { pool ->
            pool.prewarm()
            assertEquals(3, starts.get())
            assertEquals(0, closes.get())
        }
        assertEquals(3, closes.get())
    }

    @Test
    fun `prewarm timeout reports prewarm message rather than cleanup timeout and closes started helpers`() {
        val created = AtomicInteger()
        val release = CountDownLatch(1)
        val closed = AtomicInteger()
        try {
            val pool = SocketHelperPool(2, 1, prewarmTimeoutMillis = 250L) {
                val index = created.incrementAndGet()
                if (index == 2) {
                    release.await(600, TimeUnit.MILLISECONDS)
                }
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("prewarm must not perform an operation")

                    override fun retire() {
                        closed.incrementAndGet()
                    }
                }
            }
            val failure = assertThrows(IllegalStateException::class.java) { pool.prewarm() }
            assertTrue(failure.message.orEmpty().contains("prewarm timed out"), failure.message)
            assertFalse(failure.message.orEmpty().contains("cleanup timed out"), failure.message)
            pool.retire()
            assertTrue(created.get() >= 1)
            assertEquals(created.get(), closed.get())
        } finally {
            release.countDown()
        }
    }
}
