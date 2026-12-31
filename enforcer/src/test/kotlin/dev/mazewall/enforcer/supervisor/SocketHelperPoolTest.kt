package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SocketHelperPoolTest {
    @Test
    fun `interrupted owner still drains all work and preserves interrupt status`() {
        val fixture = SupervisorBoundaryFixture()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val pool = SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    entered.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    return SocketHelperResult.Connected
                }

                override fun retire() {
                    release.countDown()
                }
            }
        }
        try {
            val session = pool.session()
            val fd = SupervisorOwnedFd(
                TestFileDescriptors
                .replace<FileDescriptorRole.Generic>(52500),
                    fixture.engine.fileSystem,
            )
            session.submit(SocketOperation.Accept(0), fd)
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            Thread.currentThread().interrupt()
            session.retire()
            pool.retire()
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(listOf(52500), fixture.closed)
        } finally {
            Thread.interrupted()
            release.countDown()
            pool.retire()
        }
    }

    @Test
    fun `accepted result is closed when releasing the source fails`() {
        val fixture = SupervisorBoundaryFixture()
        fixture.engine.fileSystem.onClose = { fd ->
            fixture.closed += fd.value
            if (fd.value == 52400) SupervisorBoundaryFixture.failure(5) else SupervisorBoundaryFixture.success(0)
        }
        val source = SupervisorOwnedFd(
            TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(52400),
                fixture.engine.fileSystem,
        )
        val accepted = SupervisorOwnedFd(
            TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(52401),
                fixture.engine.fileSystem,
        )
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = SocketHelperResult.Accepted(accepted, byteArrayOf(), 0)

                override fun retire() = Unit
            }
        }.retireAfter { pool ->
            pool.session().retireAfter { session ->
                assertEquals(SocketHelperResult.Failed(5), session.submit(SocketOperation.Accept(0), source).get(5, TimeUnit.SECONDS))
            }
        }
        assertEquals(listOf(52400, 52401), fixture.closed)
    }

    @Test
    fun `failed reap retains helper capacity across executor replacement`() {
        val fixture = SupervisorBoundaryFixture()
        val created = AtomicInteger()
        val closes = AtomicInteger()
        val replaced = CountDownLatch(1)
        val fatal = LinkageError("helper linkage")
        SocketHelperPool(1, 1) {
            created.incrementAndGet()
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    Thread.currentThread().uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, failure ->
                        if (failure === fatal) replaced.countDown()
                    }
                    throw fatal
                }

                override fun retire() {
                    if (closes.incrementAndGet() == 1) throw IllegalStateException("reap failed")
                }
            }
        }.retireAfter { pool ->
            pool.session().retireAfter { session ->
                val fd = SupervisorOwnedFd(
                    TestFileDescriptors.replace<FileDescriptorRole.Generic>(52310),
                    fixture.engine.fileSystem,
                )
                val first = session.submit(SocketOperation.Accept(0), fd)
                val failure = assertThrows(java.util.concurrent.ExecutionException::class.java) { first.get(5, TimeUnit.SECONDS) }
                assertSame(fatal, failure.cause)
                assertTrue(replaced.await(5, TimeUnit.SECONDS))
                val second = session.submit(
                    SocketOperation.Accept(0),
                    SupervisorOwnedFd(
                        TestFileDescriptors.replace<FileDescriptorRole.Generic>(52311),
                        fixture.engine.fileSystem,
                    ),
                )
                second.get(5, TimeUnit.SECONDS)
                assertEquals(1, created.get())
            }
        }
        assertEquals(1, created.get())
        assertTrue(closes.get() >= 2)
    }

    @Test
    fun `fatal worker failure completes exceptionally with original identity after owned close`() {
        val fixture = SupervisorBoundaryFixture()
        val fatal = LinkageError("helper linkage")
        val uncaught = CountDownLatch(1)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    Thread.currentThread().uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, failure ->
                        assertSame(fatal, failure)
                        uncaught.countDown()
                    }
                    throw fatal
                }

                override fun retire() = Unit
            }
        }.retireAfter { pool ->
            pool.session().retireAfter { session ->
                val fd = SupervisorOwnedFd(
                    TestFileDescriptors
                    .replace<FileDescriptorRole.Generic>(52300),
                        fixture.engine.fileSystem,
                )
                val result = session.submit(SocketOperation.Accept(0), fd)
                val failure = assertThrows(java.util.concurrent.ExecutionException::class.java) { result.get(5, TimeUnit.SECONDS) }
                assertSame(fatal, failure.cause)
                assertTrue(uncaught.await(5, TimeUnit.SECONDS))
                assertEquals(listOf(52300), fixture.closed)
            }
        }
    }

    @Test
    fun `overload is EAGAIN and session cancellation reaps active helper and drops queue`() {
        val started = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val calls = AtomicInteger()
        val fixture = SupervisorBoundaryFixture()
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    calls.incrementAndGet()
                    started.countDown()
                    assertTrue(stopped.await(5, TimeUnit.SECONDS))
                    return SocketHelperResult.Connected
                }

                override fun retire() {
                    stopped.countDown()
                }
            }
        }.retireAfter { pool ->
            val session = pool.session()

            fun fd(n: Int) =
                SupervisorOwnedFd(
                TestFileDescriptors
                .replace<FileDescriptorRole.Generic>(n),
                    fixture.engine.fileSystem,
            )
            val first = session.submit(SocketOperation.Connect(byteArrayOf(2, 0)), fd(52000))
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val queued = session.submit(SocketOperation.Connect(byteArrayOf(2, 0)), fd(52001))
            val overload = session.submit(SocketOperation.Connect(byteArrayOf(2, 0)), fd(52002))
            assertEquals(SocketHelperResult.Failed(11), overload.get(5, TimeUnit.SECONDS))
            session.retire()
            assertTrue(first.isCompletedExceptionally)
            assertTrue(queued.isCompletedExceptionally)
            assertEquals(1, calls.get())
        }
        assertEquals(setOf(52000, 52001, 52002), fixture.closed.toSet())
    }

    @Test
    fun `clean helper is reused but crashed helper is replaced`() {
        val created = AtomicInteger()
        val fixture = SupervisorBoundaryFixture()
        SocketHelperPool(1, 2) {
            val number = created.incrementAndGet()
            object : SocketHelper {
                var count = 0

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    if (number == 1 && ++count == 2) throw java.io.EOFException("child exited")
                    return SocketHelperResult.Connected
                }

                override fun retire() = Unit
            }
        }.retireAfter { pool ->
            pool.session().retireAfter { session ->
                repeat(3) { index ->
                    val fd = SupervisorOwnedFd(
                        TestFileDescriptors
                        .replace<FileDescriptorRole.Generic>(52100 + index),
                            fixture.engine.fileSystem,
                    )
                    val result = session.submit(SocketOperation.Connect(byteArrayOf(2, 0)), fd).get(5, TimeUnit.SECONDS)
                    assertEquals(if (index == 1) SocketHelperResult.Failed(5) else SocketHelperResult.Connected, result)
                }
            }
            assertEquals(2, created.get())
        }
    }

    @Test
    fun `operation snapshots cannot be mutated and configuration rejects unbounded values`() {
        val bytes = byteArrayOf(2, 0)
        val operation = SocketOperation.Connect(bytes)
        bytes[0] = 9
        operation.address[0] = 8
        assertArrayEquals(byteArrayOf(2, 0), operation.address)
        assertThrows(IllegalArgumentException::class.java) { SocketOperation.Connect(ByteArray(129)) }
        assertThrows(IllegalArgumentException::class.java) { SocketHelperPool(0, 64) { error("must not spawn") } }
        assertThrows(IllegalArgumentException::class.java) { SocketHelperPool(4, -1) { error("must not spawn") } }
    }

    @Test
    fun `close does not lock on pool monitor and serializes concurrent close calls`() {
        val fixture = SupervisorBoundaryFixture()
        val helperCloseEntered = CountDownLatch(1)
        val releaseHelperClose = CountDownLatch(1)
        val pool = SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = SocketHelperResult.Connected

                override fun retire() {
                    helperCloseEntered.countDown()
                    assertTrue(releaseHelperClose.await(5, TimeUnit.SECONDS))
                }
            }
        }
        pool.session().retireAfter { session ->
            val fd = SupervisorOwnedFd(
                TestFileDescriptors.replace<FileDescriptorRole.Generic>(52600),
                fixture.engine.fileSystem,
            )
            assertEquals(SocketHelperResult.Connected, session.submit(SocketOperation.Connect(byteArrayOf(2, 0)), fd).get(5, TimeUnit.SECONDS))
        }
        val firstCloseDone = CountDownLatch(1)
        val secondCloseDone = CountDownLatch(1)
        // Holding pool's intrinsic monitor must not block close().
        synchronized(pool) {
            Thread.ofPlatform().start {
                pool.retire()
                firstCloseDone.countDown()
            }
            assertTrue(helperCloseEntered.await(5, TimeUnit.SECONDS))
            Thread.ofPlatform().start {
                pool.retire()
                secondCloseDone.countDown()
            }
            releaseHelperClose.countDown()
            assertTrue(firstCloseDone.await(5, TimeUnit.SECONDS))
            assertTrue(secondCloseDone.await(5, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `isClosedLocked reflects session and pool retirement`() {
        val pool = SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = SocketHelperResult.Connected

                override fun retire() = Unit
            }
        }
        val firstSession = pool.session()
        val secondSession = pool.session()
        assertFalse(firstSession.isClosedLocked())
        assertFalse(secondSession.isClosedLocked())

        firstSession.retire()
        assertTrue(firstSession.isClosedLocked())
        assertFalse(secondSession.isClosedLocked())

        pool.retire()
        assertTrue(secondSession.isClosedLocked())
    }
}
