package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SupervisorNotificationCancellationTest {
    @Test
    fun `closing notification cancels its helper and disposes late accepted fd without reply`() {
        val fixture = SupervisorBoundaryFixture()
        val admission = SupervisorAdmission()
        val executing = CountDownLatch(1)
        val release = CountDownLatch(1)
        val accepted = SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52700), fixture.engine.fileSystem)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    job.prepared.complete(TraceeAuthoritySnapshot(0, null, null, SupervisorRoute.AskJvm, byteArrayOf(2, 0, 0, 80, 127, 0, 0, 1)))
                    job.decision.get(5, TimeUnit.SECONDS)
                    executing.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    return SupervisorReplyEffect.AddFdAndReply(accepted, NewFdFlags.NONE)
                }

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("unused")

                override fun retire() {
                    release.countDown()
                }
            }
        }.retireAfter { pool ->
            fixture.handler(admission = admission, socketHelpers = pool).retireAfter { handler ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val work = handler.beginNotification(
                            fixture.notification(arena, Arch.AMD64[Syscall.CONNECT]),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(30000),
                        )
                        val waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                        while (executing.count > 0 && System.nanoTime() < waitUntil) {
                            assertEquals(NotificationProgress.Await, work.poll())
                            Thread.onSpinWait()
                        }
                        assertTrue(executing.await(5, TimeUnit.SECONDS))
                        work.retire()
                        work.retire()
                        val leases = (0 until 8).map { checkNotNull(admission.acquire(Tid(1))) }
                        leases.forEach { it.close() }
                        pool.retire()
                        assertTrue(fixture.replies.isEmpty())
                        assertEquals(1, fixture.closed.count { it == 52700 })
                    }
                }
            }
        }
    }

    @Test
    fun `invalid notification id aborts immediately with ENOENT and TERMINATE`() {
        SupervisorBoundaryFixture().use { fixture ->
        fixture.engine.onIoctl = { _, command, _ ->
            if (command == io.mazewall.ffi.NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.ENOENT, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        fixture.handler().retireAfter { handler ->
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val work = handler.beginNotification(
                        fixture.notification(arena, Arch.AMD64[Syscall.CONNECT]),
                        arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                        fixture.listener,
                        fixture.socket,
                        Deadline.afterMillis(30000),
                    )
                    val progress = assertInstanceOf(NotificationProgress.Ready::class.java, work.poll())
                    assertEquals(io.mazewall.platform.seccomp.daemon.NotifResult.TERMINATE, progress.result)
                    work.retire()
                }
            }
        }
        }
    }

    @Test
    fun `session wrapper forwards bindCompletionWakeup to delegate work`() {
        SupervisorBoundaryFixture().use { fixture ->
        var signalled = false
        fixture.handler().retireAfter { handler ->
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val work =
                        handler.beginNotification(
                            fixture.notification(arena, Arch.AMD64[Syscall.CONNECT]),
                            arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                            fixture.listener,
                            fixture.socket,
                            Deadline.afterMillis(5_000),
                        )
                    work.bindCompletionWakeup { signalled = true }
                    work.poll()
                    work.retire()
                }
            }
        }
        assertEquals(false, signalled)
        }
    }
}
