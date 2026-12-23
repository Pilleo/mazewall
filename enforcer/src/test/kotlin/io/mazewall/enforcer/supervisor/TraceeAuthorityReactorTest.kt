package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class TraceeAuthorityReactorTest {
    @Test
    fun `blocked authority preparation yields and cancellation disposes late effect without reply`() {
        val fixture = SupervisorBoundaryFixture()
        val started = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val opened = SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52900), fixture.engine.fileSystem)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Unexpected socket request")

                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    started.countDown()
                    assertTrue(stopped.await(5, TimeUnit.SECONDS))
                    return SupervisorReplyEffect.AddFdAndReply(
                        opened,
                        io.mazewall.platform.lifecycle
                        .NewFdFlags(0),
                    )
                }

                override fun retire() {
                    stopped.countDown()
                }
            }
        }.retireAfter { pool ->
            SupervisorSessionHandler(fixture.socket, fixture.listener, fixture.engine, fixture.sockets, socketHelpers = pool, authorityRoots = emptyList()).retireAfter { handler ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                    val work = handler.beginNotification(
                        fixture.notification(arena, Arch.AMD64.openat),
                        arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                        fixture.listener,
                        fixture.socket,
                        Deadline.afterMillis(30000),
                    )
                    assertEquals(NotificationProgress.Await, work.poll())
                    assertTrue(started.await(5, TimeUnit.SECONDS))
                    assertEquals(NotificationProgress.Await, work.poll())
                    work.retire()
                    pool.retire()
                    assertEquals(1, fixture.closed.count { it == 52900 })
                    assertTrue(fixture.replies.isEmpty())
                    assertEquals(0, fixture.writeCount)
                }
                }
            }
        }
    }

    @Test
    fun `queue saturation completes preparation with EAGAIN without waiting for a helper`() {
        val started = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Unexpected socket request")

                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    started.countDown()
                    assertTrue(stopped.await(5, TimeUnit.SECONDS))
                    return SupervisorReplyEffect.Error()
                }

                override fun retire() {
                    stopped.countDown()
                }
            }
        }.retireAfter { pool ->
            fun job() =
                TraceeAuthorityJob(
                io.mazewall.platform.seccomp
                .SeccompNotification(42, 123, Arch.AMD64.audit, Arch.AMD64.openat, LongArray(6)),
                    Deadline.afterMillis(30000),
                    emptyList(),
            )
            pool.session().submitAuthority(job())
            assertTrue(started.await(5, TimeUnit.SECONDS))
            pool.session().submitAuthority(job())
            val overflow = job()
            val result = pool.session().submitAuthority(overflow).get(1, TimeUnit.SECONDS)
            assertEquals(SocketHelperResult.Failed(11), result)
            assertEquals(11, assertInstanceOf(SupervisorRoute.Abort::class.java, overflow.prepared.getNow(null).route).errno)
        }
    }

    @Test
    fun `repolling in ReplyOffered or Closed fails with explicit phase message and disposes handoff once`() {
        val fixture = SupervisorBoundaryFixture()
        val opened = SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52910), fixture.engine.fileSystem)
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Unexpected socket request")

                override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                    job.prepared.complete(TraceeAuthoritySnapshot(1, "/tmp/a", "/tmp/a", SupervisorRoute.Continue, null))
                    job.decision.get(5, TimeUnit.SECONDS)
                    return SupervisorReplyEffect.AddFdAndReply(
                        opened,
                        io.mazewall.platform.lifecycle
                            .NewFdFlags(0),
                    )
                }

                override fun retire() = Unit
            }
        }.retireAfter { pool ->
            SupervisorSessionHandler(
                fixture.socket,
                fixture.listener,
                fixture.engine,
                fixture.sockets,
                socketHelpers = pool,
                authorityRoots = emptyList(),
            ).retireAfter { handler ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val work =
                            handler.beginNotification(
                                fixture.notification(arena, Arch.AMD64.openat),
                                arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                fixture.listener,
                                fixture.socket,
                                Deadline.afterMillis(30_000),
                            )
                        val progress = pollUntilReady(work)
                        assertInstanceOf(NotificationProgress.Ready::class.java, progress)

                        val repollFailure = assertThrows(IllegalStateException::class.java) { work.poll() }
                        assertTrue(
                            repollFailure.message?.contains("ReplyOffered") == true,
                            "Expected ReplyOffered phase failure, got: ${repollFailure.message}",
                        )

                        work.retire()
                        work.retire()
                        val closedFailure = assertThrows(IllegalStateException::class.java) { work.poll() }
                        assertTrue(
                            closedFailure.message?.contains("Closed") == true,
                            "Expected Closed phase failure, got: ${closedFailure.message}",
                        )
                        assertEquals(1, fixture.closed.count { it == 52910 })
                        assertEquals(0, fixture.replies.size)
                    }
                }
            }
        }
    }

    @Test
    fun `closing in every live phase and invalidation in AwaitingSnapshot disposes helper resources cleanly`() {
        // 1. Close in AwaitingVerdict with late helper completion.
        run {
            val fixture = SupervisorBoundaryFixture()
            val verdictPhase = CountDownLatch(1)
            val releaseHelper = CountDownLatch(1)
            val opened = SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52920), fixture.engine.fileSystem)
            SocketHelperPool(1, 1) {
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("Unexpected socket request")

                    override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                        job.prepared.complete(TraceeAuthoritySnapshot(1, "/tmp/ask", "/tmp/ask", SupervisorRoute.AskJvm, null))
                        verdictPhase.countDown()
                        assertTrue(releaseHelper.await(5, TimeUnit.SECONDS))
                        return SupervisorReplyEffect.AddFdAndReply(
                            opened,
                            io.mazewall.platform.lifecycle
                                .NewFdFlags(0),
                        )
                    }

                    override fun retire() {
                        releaseHelper.countDown()
                    }
                }
            }.retireAfter { pool ->
                SupervisorSessionHandler(
                    fixture.socket,
                    fixture.listener,
                    fixture.engine,
                    fixture.sockets,
                    socketHelpers = pool,
                    authorityRoots = emptyList(),
                ).retireAfter { handler ->
                    NativeArena.ofConfined().use { arena ->
                        with(arena) {
                            val work =
                                handler.beginNotification(
                                    fixture.notification(arena, Arch.AMD64.clone),
                                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                    fixture.listener,
                                    fixture.socket,
                                    Deadline.afterMillis(30_000),
                                )
                            assertTrue(verdictPhase.await(5, TimeUnit.SECONDS))
                            assertEquals(NotificationProgress.Await, work.poll()) // AwaitingSnapshot -> AwaitingVerdict
                            assertEquals(NotificationProgress.Await, work.poll()) // polling AwaitingVerdict
                            work.retire()
                            releaseHelper.countDown()
                            pool.retire()
                            assertEquals(1, fixture.closed.count { it == 52920 })
                            assertTrue(fixture.replies.isEmpty())
                        }
                    }
                }
            }
        }

        // 2. Close in PreparingExec cleanly closes the exec work without replying.
        run {
            val fixture = SupervisorBoundaryFixture()
            val enteredPreparingExec = CountDownLatch(1)
            fixture.engine.onPoll = { _, _, _ ->
                enteredPreparingExec.countDown()
                LinuxNative.SyscallResult.Success(0L)
            }
            val readyForExec = CountDownLatch(1)
            SocketHelperPool(1, 1) {
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("Unexpected socket request")

                    override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                        job.prepared.complete(TraceeAuthoritySnapshot(1, "/bin/true", "/bin/true", SupervisorRoute.SecureExec, null))
                        val decision = job.decision.get(5, TimeUnit.SECONDS)
                        assertEquals(SupervisorRoute.SecureExec, decision.route)
                        readyForExec.countDown()
                        return SupervisorReplyEffect.SecureExecAndReply(
                            SecureExecRequest(Tid(1), 0, 0, Arch.AMD64.execveat.toLong()),
                            SupervisorDescriptorResult.Denied(13),
                            0,
                        )
                    }

                    override fun retire() = Unit
                }
            }.retireAfter { pool ->
                SupervisorSessionHandler(
                    fixture.socket,
                    fixture.listener,
                    fixture.engine,
                    fixture.sockets,
                    socketHelpers = pool,
                    authorityRoots = emptyList(),
                ).retireAfter { handler ->
                    NativeArena.ofConfined().use { arena ->
                        with(arena) {
                            val work =
                                handler.beginNotification(
                                    fixture.notification(arena, Arch.AMD64.execve),
                                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                    fixture.listener,
                                    fixture.socket,
                                    Deadline.afterMillis(30_000),
                                )
                            awaitCondition(
                                description = "PreparingExec phase reached",
                                timeout = java.time.Duration.ofSeconds(5),
                            ) {
                                work.poll() == NotificationProgress.Await && enteredPreparingExec.count == 0L
                            }
                            assertEquals(NotificationProgress.Await, work.poll())
                            work.retire()
                            work.retire()
                            assertTrue(fixture.replies.isEmpty())
                        }
                    }
                }
            }
        }

        // 3. Invalid ID_VALID during AwaitingSnapshot -> terminal TERMINATE AND disposes late helper result.
        run {
            val fixture = SupervisorBoundaryFixture()
            val isValid = AtomicBoolean(true)
            val baseIoctl = fixture.engine.onIoctl
            fixture.engine.onIoctl = { fd, command, buffer ->
                if (command == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID && !isValid.get()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                } else {
                    baseIoctl(fd, command, buffer)
                }
            }
            val snapshotDone = CountDownLatch(1)
            val releaseHelper = CountDownLatch(1)
            val disposedLate = AtomicInteger(0)
            val opened = SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52922), fixture.engine.fileSystem)
            SocketHelperPool(1, 1) {
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("Unexpected socket request")

                    override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
                        job.prepared.complete(TraceeAuthoritySnapshot(1, "/tmp/inv", "/tmp/inv", SupervisorRoute.Continue, null))
                        snapshotDone.countDown()
                        assertTrue(releaseHelper.await(5, TimeUnit.SECONDS))
                        return SupervisorReplyEffect.AddFdAndReply(
                            opened,
                            io.mazewall.platform.lifecycle
                                .NewFdFlags(0),
                        )
                    }

                    override fun retire() {
                        releaseHelper.countDown()
                    }
                }
            }.retireAfter { pool ->
                SupervisorSessionHandler(
                    fixture.socket,
                    fixture.listener,
                    fixture.engine,
                    fixture.sockets,
                    socketHelpers = pool,
                    authorityRoots = emptyList(),
                ).retireAfter { handler ->
                    NativeArena.ofConfined().use { arena ->
                        with(arena) {
                            val work =
                                handler.beginNotification(
                                    fixture.notification(arena, Arch.AMD64.openat),
                                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                                    fixture.listener,
                                    fixture.socket,
                                    Deadline.afterMillis(30_000),
                                )
                            assertTrue(snapshotDone.await(5, TimeUnit.SECONDS))
                            isValid.set(false)
                            val ready = assertInstanceOf(NotificationProgress.Ready::class.java, work.poll())
                            assertEquals(NotifResult.TERMINATE, ready.result)
                            releaseHelper.countDown()
                            pool.retire()
                            awaitCondition(
                                description = "Late helper FD disposed after AwaitingSnapshot invalidation",
                                timeout = java.time.Duration.ofSeconds(5),
                            ) {
                                val count = fixture.closed.count { it == 52922 }
                                disposedLate.set(count)
                                count == 1
                            }
                            assertEquals(1, disposedLate.get(), "Late helper FD after AwaitingSnapshot invalidation must be disposed")
                            work.retire()
                        }
                    }
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun pollUntilReady(work: io.mazewall.platform.seccomp.daemon.NotificationWork): NotificationProgress.Ready {
        var ready: NotificationProgress.Ready? = null
        awaitCondition(
            description = "NotificationWork reaches Ready",
            timeout = java.time.Duration.ofSeconds(5),
        ) {
            when (val next = work.poll()) {
                NotificationProgress.Await -> false
                is NotificationProgress.Ready -> {
                    ready = next
                    true
                }
            }
        }
        return checkNotNull(ready)
    }
}
