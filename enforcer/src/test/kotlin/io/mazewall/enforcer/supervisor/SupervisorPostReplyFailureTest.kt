package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SupervisorPostReplyFailureTest {
    @Test
    fun `unresolved synchronous path is denied before descriptor allocation`() {
        SupervisorBoundaryFixture().use { fixture ->
        val fatal = LinkageError("fatal opened-source cleanup")
        fixture.engine.fileSystem.onClose = { fd ->
            fixture.closed += fd.value
            if (fd.value == 51002) throw fatal
            SupervisorBoundaryFixture.success(0)
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                fixture.handler().retireAfter { handler ->
                    handler
                        .beginNotification(
                            fixture.notification(arena, Arch.AMD64[Syscall.OPEN]),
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
                            assertAll(
                                { assertEquals(NotifResult.HANDLED, ready.result) },
                                { assertEquals(UserNotifReplyResult.Sent, ready.reply()) },
                                { assertEquals(listOf(KernelReply(42, -1, 0, false)), fixture.replies) },
                                { assertEquals(emptyList<Long>(), fixture.closed) },
                                { assertEquals(0, fixture.writeCount) },
                            )
                        }
                }
            }
        }
        }
    }
}
