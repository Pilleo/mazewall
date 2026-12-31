package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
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
