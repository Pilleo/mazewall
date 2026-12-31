package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ControlSocketFailure
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import java.util.concurrent.TimeUnit

class SupervisorSessionMatrixTest {
    private data class Case(
        val name: String,
        val nr: Int = Arch.AMD64[Syscall.CLONE],
        val configure: (SupervisorBoundaryFixture) -> Unit = {},
        val expectedReplies: Int = 1,
        val expectedError: Int = 0,
        val expectedInjection: Boolean = false,
        val expectedResult: NotifResult = NotifResult.HANDLED,
        val expectedFailureErrno: Int? = null,
        val expectReplyFailure: Boolean = false,
        val deadlineMillis: Long = 30_000,
    )

    @TestFactory
    fun `every terminal route has one confirmed reply or an explicit terminal failure`(): List<DynamicTest> =
        listOf(
            Case("continue"),
            Case("policy deny", configure = { it.decision = 0 }, expectedError = -13),
            Case(
                "timeout",
                configure = { it.engine.pollResult = SupervisorBoundaryFixture.success(0) },
                expectedReplies = 0,
                expectedFailureErrno = NativeConstants.ETIMEDOUT,
                deadlineMillis = 50,
            ),
            Case("malformed verdict", configure = { it.decision = 99 }, expectedError = -1),
            Case("oversized path frame", Arch.AMD64[Syscall.CLONE], { it.pathLength = 4097 }, expectedError = -1, expectedResult = NotifResult.TERMINATE),
            Case("open", Arch.AMD64[Syscall.OPEN], expectedError = -1),
            Case("openat", Arch.AMD64[Syscall.OPENAT], expectedError = -1),
            Case("openat2", Arch.AMD64[Syscall.OPENAT2], expectedError = -1),
            Case("connect", Arch.AMD64[Syscall.CONNECT]),
            Case("accept", Arch.AMD64[Syscall.ACCEPT]),
            Case("secure exec without path", Arch.AMD64[Syscall.EXECVE], expectedError = -1),
            Case("id mismatch", configure = { it.responseId = 99 }, expectedError = -1, expectedResult = NotifResult.TERMINATE),
            Case("reply failure", configure = { it.replyResult = SupervisorBoundaryFixture.failure(13) }, expectReplyFailure = true),
            Case("injection failure", Arch.AMD64[Syscall.OPEN], { it.injectionResult = SupervisorBoundaryFixture.failure(1) }, expectedError = -1),
        ).map { case ->
            DynamicTest.dynamicTest(case.name) {
                SupervisorBoundaryFixture().use { fixture ->
                case.configure(fixture)
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        fixture.handler().retireAfter { handler ->
                            handler
                                .beginNotification(
                                    fixture.notification(arena, case.nr),
                                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                    fixture.listener,
                                    fixture.socket,
                                    Deadline.afterMillis(case.deadlineMillis),
                                ).retireAfter { work ->
                                    if (case.expectedFailureErrno != null) {
                                        val failure = assertThrows(ControlSocketFailure::class.java) {
                                            pollUntilDone(work)
                                        }
                                        assertEquals(case.expectedFailureErrno, failure.errno)
                                    } else {
                                        val ready = pollUntilDone(work)
                                        assertEquals(case.expectedResult, ready.result, "terminal result")
                                        val replyResult = ready.reply()
                                        if (case.expectReplyFailure) {
                                            assertInstanceOf(UserNotifReplyResult.Failed::class.java, replyResult)
                                        } else {
                                            assertEquals(UserNotifReplyResult.Sent, replyResult)
                                        }
                                    }
                                    assertEquals(case.expectedReplies, fixture.replies.size, "terminal failure must never attempt a second reply")
                                    fixture.replies.forEach { reply ->
                                        assertEquals(42L, reply.id)
                                        assertEquals(case.expectedError, reply.error)
                                        assertEquals(case.expectedInjection, reply.injected)
                                    }
                                }
                        }
                    }
                }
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
}
