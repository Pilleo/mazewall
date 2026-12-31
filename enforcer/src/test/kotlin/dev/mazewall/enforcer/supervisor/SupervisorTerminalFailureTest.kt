package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.SupervisorResponseLayout
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ControlSocketFailure
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SupervisorTerminalFailureTest {
    private data class UnusableExchange(
        val name: String,
        val configure: (SupervisorBoundaryFixture) -> Unit,
        val resultType: Class<out JvmExchangeResult>,
        val expectedControlFailureErrno: Int? = null,
    )

    private fun unusableExchanges() =
        listOf(
            UnusableExchange(
                "timeout",
                { fixture ->
                    fixture.engine.pollResult = SupervisorBoundaryFixture.success(0)
                    fixture.engine.onPoll = { fds, _, _ ->
                        val poll = PollFdSegment.of(fds)
                        val events = poll.getEvents()
                        if (events.toInt() and NativeConstants.POLLOUT.toInt() != 0) {
                            poll.setRevents(events)
                            SupervisorBoundaryFixture.success(1)
                        } else {
                            fixture.nowNanos += TimeUnit.MILLISECONDS.toNanos(60)
                            poll.setRevents(0)
                            SupervisorBoundaryFixture.success(0)
                        }
                    }
                },
                JvmExchangeResult.Timeout::class.java,
                expectedControlFailureErrno = NativeConstants.ETIMEDOUT,
            ),
            UnusableExchange("oversized path", { it.pathLength = 4097 }, JvmExchangeResult.Malformed::class.java),
            UnusableExchange("ID mismatch", { it.responseId = 99 }, JvmExchangeResult.Malformed::class.java),
            UnusableExchange(
                "transport EOF",
                { it.frameLength = 0 },
                JvmExchangeResult.TransportFailed::class.java,
                expectedControlFailureErrno = NativeConstants.EIO,
            ),
        )

    @TestFactory
    fun `unusable exchange remains observable when its closer throws`(): List<DynamicTest> =
        unusableExchanges().map { case ->
            DynamicTest.dynamicTest(case.name) {
                val fixture = SupervisorBoundaryFixture()
                case.configure(fixture)
                val closer = ThrowingCloser(fixture.sockets)
                NativeArena.ofConfined().use { arena ->
                    val result = assertDoesNotThrow<JvmExchangeResult> {
                        with(arena) { JvmVerdictExchange(fixture.engine, fixture.socket, closer).receive(fixture.context(arena).request) }
                    }
                    assertInstanceOf(case.resultType, result)
                    assertSame(closer.failure, result.cleanupFailure, "cleanup evidence must accompany the original exchange outcome")
                }
                assertEquals(1, closer.attempts.get())
                assertEquals(0, fixture.replies.size)
            }
        }

    @TestFactory
    fun `failed exchange and failed close cannot admit a second notification`(): List<DynamicTest> =
        unusableExchanges().map { case ->
            DynamicTest.dynamicTest(case.name) {
                SupervisorBoundaryFixture().use { fixture ->
                case.configure(fixture)
                val closer = ThrowingCloser(fixture.sockets)
                val handler = fixture.handler(closer, nanoTime = { fixture.nowNanos })
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        handler
                            .beginNotification(
                                fixture.notification(arena, Arch.AMD64[Syscall.CLONE]),
                                arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                fixture.listener,
                                fixture.socket,
                                Deadline.afterMillis(50, fixture.nowNanos),
                            ).retireAfter { work ->
                                val expectedErrno = case.expectedControlFailureErrno
                                if (expectedErrno != null) {
                                    val failure = assertThrows(ControlSocketFailure::class.java) { pollUntilDone(work) }
                                    assertEquals(expectedErrno, failure.errno)
                                    assertEquals(0, fixture.replies.size)
                                } else {
                                    val ready = pollUntilDone(work)
                                    assertEquals(NotifResult.TERMINATE, ready.result)
                                    assertEquals(UserNotifReplyResult.Sent, ready.reply())
                                    assertEquals(listOf(KernelReply(42, -1, 0, false)), fixture.replies)
                                }
                            }
                        assertSame(closer.failure, assertThrows(IllegalStateException::class.java) { handler.retire() })
                        fixture.engine.pollResult = SupervisorBoundaryFixture.success(1)
                        fixture.pathLength = null
                        fixture.frameLength = SupervisorResponseLayout.SIZE
                        fixture.responseId = 43
                        val next = fixture.notification(arena, Arch.AMD64[Syscall.CLONE]).also { it.writeLong(0, 43) }
                        assertThrows(IllegalStateException::class.java) {
                            handler.beginNotification(
                                next,
                                arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                fixture.listener,
                                fixture.socket,
                                Deadline.afterMillis(50, fixture.nowNanos),
                            )
                        }
                    }
                }
                assertTrue(closer.attempts.get() >= 1)
                assertEquals(1, fixture.writeCount)
                }
            }
        }

    context(arena: NativeArena)
    private fun pollUntilDone(work: dev.mazewall.platform.seccomp.daemon.NotificationWork): NotificationProgress.Ready {
        val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < waitUntil) {
            val progress = work.poll()
            if (progress is NotificationProgress.Ready) return progress
            Thread.onSpinWait()
        }
        error("NotificationWork did not reach Ready within 5 seconds")
    }

    private class ThrowingCloser(
        delegate: SocketManager,
    ) : SocketManager by delegate {
        val attempts = AtomicInteger()
        val failure = IllegalStateException("failure before native close dispatch")

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
            attempts.incrementAndGet()
            throw failure
        }
    }
}
