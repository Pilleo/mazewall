package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SupervisorReplyAllocationTest {
    @TestFactory
    fun `notification work poll failure propagates and closing handler terminates admission`(): List<DynamicTest> =
        listOf(false, true).map { fatal ->
            DynamicTest.dynamicTest(if (fatal) "fatal poll failure" else "ordinary poll failure") {
                val fixture = SupervisorBoundaryFixture()
                val failure: Throwable = if (fatal) OutOfMemoryError("poll failed") else IllegalStateException("poll failed")
                val faults = AtomicInteger()
                fixture.engine.memory.onWrite = { _, _, _ ->
                    faults.incrementAndGet()
                    throw failure
                }
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val handler = fixture.handler()
                        val escaped = try {
                            handler
                                .beginNotification(
                                    fixture.notification(arena, Arch.AMD64[Syscall.CLONE]),
                                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                    fixture.listener,
                                    fixture.socket,
                                    Deadline.afterMillis(30_000),
                                ).retireAfter { work ->
                                    assertEquals(NotificationProgress.Await, work.poll())
                                    val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                                    while (System.nanoTime() < waitUntil) {
                                        if (work.poll() !is NotificationProgress.Await) error("Expected poll failure before Ready")
                                        Thread.onSpinWait()
                                    }
                                    error("Timed out waiting for poll failure")
                                }
                            null
                        } catch (error: Throwable) {
                            error
                        }
                        handler.retire()
                        fixture.responseId = 43
                        val next = fixture.notification(arena, Arch.AMD64[Syscall.CLONE]).also { it.writeLong(0, 43) }
                        assertThrows(IllegalStateException::class.java) {
                            handler.beginNotification(
                                next,
                                arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                fixture.listener,
                                fixture.socket,
                                Deadline.afterMillis(30_000),
                            )
                        }
                        assertAll(
                            { assertSame(failure, escaped) },
                            { assertEquals(1, faults.get()) },
                            { assertEquals(emptyList<KernelReply>(), fixture.replies) },
                            { assertEquals(emptyList<Int>(), fixture.closed) },
                            { assertEquals(0, fixture.writeCount) },
                            { assertEquals(1, fixture.sockets.closeCalledCount.get()) },
                        )
                    }
                }
            }
        }

    @Test
    fun `closing in-flight async route disposes unconsumed effect without emitting a reply`() {
        val fixture = SupervisorBoundaryFixture()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val closedAccepted = CountDownLatch(1)
        fixture.engine.fileSystem.onClose = { fd ->
            fixture.closed += fd.value
            if (fd.value == 51004) closedAccepted.countDown()
            SupervisorBoundaryFixture.success(0)
        }
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    job.prepared.complete(TraceeAuthoritySnapshot(0, null, null, SupervisorRoute.AskJvm, byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1)))
                    job.decision.get(5, TimeUnit.SECONDS)
                    entered.countDown()
                    release.awaitOrFail("release connect after work close")
                    return SupervisorReplyEffect.AddFdAndReply(
                        SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(51004), fixture.engine.fileSystem),
                        NewFdFlags.NONE,
                    )
                }

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("unused")

                override fun retire() = Unit
            }
        }.retireAfter { pool ->
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val handler = fixture.handler(socketHelpers = pool)
                    val work = handler.beginNotification(
                        fixture.notification(arena, Arch.AMD64[Syscall.CONNECT]),
                        arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                        fixture.listener,
                        fixture.socket,
                        Deadline.afterMillis(30_000),
                    )
                    val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                    while (entered.count > 0 && System.nanoTime() < waitUntil) {
                        assertEquals(NotificationProgress.Await, work.poll())
                        Thread.onSpinWait()
                    }
                    entered.awaitOrFail("accept worker entered")
                    handler.retire()
                    release.countDown()
                    closedAccepted.awaitOrFail("late accepted descriptor disposed")
                    assertAll(
                        { assertEquals(emptyList<KernelReply>(), fixture.replies) },
                        { assertEquals(setOf(51004), fixture.closed.toSet()) },
                        { assertEquals(1, fixture.writeCount) },
                        { assertEquals(1, fixture.sockets.closeCalledCount.get()) },
                    )
                }
            }
        }
    }
}
