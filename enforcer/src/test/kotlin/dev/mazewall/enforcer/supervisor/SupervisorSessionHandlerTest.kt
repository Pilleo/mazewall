package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ControlSocketFailure
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.ReceiveOutcome
import dev.mazewall.platform.seccomp.daemon.UserNotifReceive
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.concurrent.TimeUnit

class SupervisorSessionHandlerTest {
    @Test
    fun `reactor adapter yields across control IO and leaves reply to the terminal lease`() {
        SupervisorBoundaryFixture().use { fixture ->
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            arena.allocate(Layouts.SECCOMP_NOTIF).also(::notification),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30_000),
                        ).retireAfter { work ->
                            var progress: NotificationProgress
                            do {
                                progress = work.poll()
                            } while (progress is NotificationProgress.Await)
                            val ready = progress as NotificationProgress.Ready
                            assertEquals(emptyList<KernelReply>(), fixture.replies)
                            assertEquals(1, fixture.writeCount)
                            assertEquals(1, fixture.readCount)
                            assertEquals(UserNotifReplyResult.Sent, ready.reply())
                            assertEquals(listOf(KernelReply(42, 0, 1, false)), fixture.replies)
                        }
                }
            }
        }
        }
    }

    @Test
    fun `notification receive retries EINTR and sends exactly one confirmed reply`() {
        SupervisorBoundaryFixture().use { fixture ->
        var receives = 0
        val replies = fixture.engine.onIoctl
        fixture.engine.onIoctl = { fd, command, buffer ->
            if (command == IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code) {
                if (++receives == 1) {
                    SupervisorBoundaryFixture.failure(NativeConstants.EINTR)
                } else {
                    notification(buffer)
                    SupervisorBoundaryFixture.success(0)
                }
            } else {
                replies(fd, command, buffer)
            }
        }
        NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            assertEquals(ReceiveOutcome.RetryAfterPoll, UserNotifReceive.receiveOne(fixture.engine.raw, fixture.listener, notif))
            assertEquals(ReceiveOutcome.Received, UserNotifReceive.receiveOne(fixture.engine.raw, fixture.listener, notif))
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(notif, arena.allocate(Layouts.SECCOMP_NOTIF_RESP), fixture.listener, fixture.socket, Deadline.afterMillis(30_000))
                        .retireAfter { work ->
                            var progress: NotificationProgress
                            do {
                                progress = work.poll()
                            } while (progress is NotificationProgress.Await)
                            val ready = progress as NotificationProgress.Ready
                            assertEquals(UserNotifReplyResult.Sent, ready.reply())
                        }
                }
            }
        }
        assertEquals(2, receives)
        assertEquals(listOf(KernelReply(42, 0, 1, false)), fixture.replies)
        }
    }

    @Test
    fun `native send failure terminates instead of falling through into a second reply`() {
        SupervisorBoundaryFixture().use { fixture ->
        fixture.replyResult = SupervisorBoundaryFixture.failure(13)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            arena.allocate(Layouts.SECCOMP_NOTIF).also(::notification),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30_000),
                        ).retireAfter { work ->
                            var progress: NotificationProgress
                            do {
                                progress = work.poll()
                            } while (progress is NotificationProgress.Await)
                            val ready = progress as NotificationProgress.Ready
                            val failed = assertInstanceOf(UserNotifReplyResult.Failed::class.java, ready.reply())
                            assertEquals(13, failed.errno)
                        }
                }
            }
        }
        assertEquals(1, fixture.replies.size)
        assertEquals(1, fixture.sockets.closeCalledCount.get())
        }
    }

    @Test
    fun `request write failure surfaces ControlSocketFailure without emitting a reply`() {
        SupervisorBoundaryFixture().use { fixture ->
        fixture.engine.memory.onWrite = { _, _, _ -> SupervisorBoundaryFixture.failure(13) }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            arena.allocate(Layouts.SECCOMP_NOTIF).also(::notification),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30_000),
                        ).retireAfter { work ->
                            assertEquals(NotificationProgress.Await, work.poll())
                            val failure = assertThrows(ControlSocketFailure::class.java) { pollUntilFailure(work) }
                            assertEquals(13, failure.errno)
                        }
                }
            }
        }
        assertEquals(0, fixture.replies.size)
        }
    }

    @Test
    fun `VM errors propagate without being mistaken for policy denials`() {
        SupervisorBoundaryFixture().use { fixture ->
        fixture.engine.memory.onWrite = { _, _, _ -> throw OutOfMemoryError("test heap exhaustion") }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            arena.allocate(Layouts.SECCOMP_NOTIF).also(::notification),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30_000),
                        ).retireAfter { work ->
                            assertEquals(NotificationProgress.Await, work.poll())
                            assertThrows(OutOfMemoryError::class.java) { pollUntilFailure(work) }
                        }
                }
            }
        }
        assertEquals(0, fixture.replies.size)
        }
    }

    @Test
    fun `post-terminal poll cannot emit another reply`() {
        SupervisorBoundaryFixture().use { fixture ->
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            arena.allocate(Layouts.SECCOMP_NOTIF).also(::notification),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30_000),
                        ).retireAfter { work ->
                            var progress: NotificationProgress
                            do {
                                progress = work.poll()
                            } while (progress is NotificationProgress.Await)
                            val ready = progress as NotificationProgress.Ready
                            assertEquals(UserNotifReplyResult.Sent, ready.reply())
                            assertThrows(IllegalStateException::class.java) { work.poll() }
                        }
                }
            }
        }
        assertEquals(1, fixture.replies.size)
        }
    }

    context(arena: NativeArena)
    private fun pollUntilFailure(work: dev.mazewall.platform.seccomp.daemon.NotificationWork) {
        val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < waitUntil) {
            if (work.poll() !is NotificationProgress.Await) error("Expected poll failure before Ready")
            Thread.onSpinWait()
        }
        error("Timed out waiting for poll failure")
    }

    private fun notification(buffer: ManagedSegment) {
        buffer.writeLong(0, 42)
        buffer.writeInt(8, 1)
        buffer.writeInt(16, Arch.AMD64[Syscall.CLONE])
        buffer.writeInt(20, Arch.AMD64.audit)
    }
}
