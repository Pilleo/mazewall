package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SupervisorSocketSessionTest {
    @Test
    fun `daemon shutdown owns and closes its shared helper capacity`() {
        val fixture = SupervisorBoundaryFixture()
        val pool = SocketHelperPool(1, 1) { error("idle daemon must not launch a helper") }
        SupervisorDaemonEngine("/tmp/unused-socket-helper-owner", fixture.engine, fixture.sockets, pool).retireAfter { daemon ->
            daemon.triggerGlobalShutdown("test")
            assertThrows(IllegalStateException::class.java) { pool.session() }
        }
    }

    @Test
    fun `closing session cancels pending socket operation without a late reply`() {
        val fixture = SupervisorBoundaryFixture()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    started.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    return SocketHelperResult.Connected
                }

                override fun retire() {
                    release.countDown()
                }
            }
        }.retireAfter { pool ->
            val handler = fixture.handler(socketHelpers = pool)
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val work = handler.beginNotification(
                        fixture.notification(arena, Arch.AMD64.connect),
                        arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                        fixture.listener,
                        fixture.socket,
                        Deadline.afterMillis(30_000),
                    )
                    val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                    while (started.count > 0 && System.nanoTime() < waitUntil) {
                        assertEquals(NotificationProgress.Await, work.poll())
                        Thread.onSpinWait()
                    }
                }
                assertTrue(started.await(5, TimeUnit.SECONDS))
                handler.retire()
            }
            pool.retire() // Cancellation schedules reap; explicit shutdown joins owned cleanup.
            assertEquals(0, fixture.replies.size)
            assertEquals(setOf(51005, 51006), fixture.closed.toSet())
        }
    }
}
