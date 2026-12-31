package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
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
        val helperRetired = CountDownLatch(1)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    job.prepared.complete(TraceeAuthoritySnapshot(0, null, null, SupervisorRoute.AskJvm, byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1)))
                    job.decision.get(5, TimeUnit.SECONDS)
                    started.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    return SupervisorReplyEffect.Value(0)
                }

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("unused")

                override fun retire() {
                    helperRetired.countDown()
                    release.countDown()
                }
            }
        }.retireAfter { pool ->
            val handler = fixture.handler(socketHelpers = pool)
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val work = handler.beginNotification(
                        fixture.notification(arena, Arch.AMD64[Syscall.CONNECT]),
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
            assertEquals(0L, helperRetired.count)
            assertTrue(fixture.closed.isEmpty())
        }
    }
}
