package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.TypedSegment
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.networking.ConfinedHelperControlTest
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.PreludeOutcome
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.file.Path
import java.util.HexFormat
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * Verifies supervisor-owned single-use `(invocationId, publicationId)` consumption on the real
 * [ConfinedHelperControl.LiveAdmission] + [LiveListenerHandler] path without mutating worker memory.
 */
class LiveSingleUsePublicationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `replaying consumed publication fails closed with zero helper open while fresh token succeeds`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val first = harness.runNotification(notifId = 10L, invocationId = 10L, publicationId = 11L)
            assertEquals(1, first.helperOpens)
            assertEquals(1, first.addFdCalls)
            assertEquals(0, first.sendCalls)
            assertEquals(UserNotifReplyResult.Sent, first.replyOutcome)
            assertEquals(NotifResult.HANDLED, first.notifResult)
            assertEquals(1, first.closedHelperFds)

            val replay = harness.runNotification(notifId = 11L, invocationId = 10L, publicationId = 11L)
            assertEquals(0, replay.helperOpens)
            assertEquals(0, replay.addFdCalls)
            assertEquals(1, replay.sendCalls)
            assertEquals(-NativeConstants.EPERM, replay.sendError)
            assertEquals(0, replay.sendFlags)
            assertEquals(NotifResult.HANDLED, replay.notifResult)

            val fresh = harness.runNotification(notifId = 12L, invocationId = 12L, publicationId = 13L)
            assertEquals(1, fresh.helperOpens)
            assertEquals(1, fresh.addFdCalls)
            assertEquals(0, fresh.sendCalls)
            assertEquals(UserNotifReplyResult.Sent, fresh.replyOutcome)
            assertEquals(NotifResult.HANDLED, fresh.notifResult)
            harness.close()
        }
    }

    @Test
    fun `regressed invocation or publication fails closed with zero helper open`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val initial = harness.runNotification(notifId = 20L, invocationId = 10L, publicationId = 11L)
            assertEquals(1, initial.addFdCalls)
            assertEquals(UserNotifReplyResult.Sent, initial.replyOutcome)

            val cases = listOf(
                10L to 12L, // same invocationId, newer publicationId
                11L to 11L, // newer invocationId, same publicationId
                9L to 12L, // regressed invocationId
                12L to 10L, // regressed publicationId
            )
            cases.forEachIndexed { idx, (inv, pub) ->
                val denied = harness.runNotification(notifId = 21L + idx, invocationId = inv, publicationId = pub)
                assertEquals(0, denied.helperOpens, "Expected zero helper open for ($inv, $pub)")
                assertEquals(0, denied.addFdCalls, "Expected zero ADDFD for ($inv, $pub)")
                assertEquals(1, denied.sendCalls, "Expected denial SEND for ($inv, $pub)")
                assertEquals(-NativeConstants.EPERM, denied.sendError, "Expected -EPERM for ($inv, $pub)")
                assertEquals(0, denied.sendFlags, "CONTINUE forbidden for ($inv, $pub)")
                assertEquals(NotifResult.HANDLED, denied.notifResult, "Expected HANDLED for ($inv, $pub)")
            }
            harness.close()
        }
    }

    @Test
    fun `ENOENT on ADDFD SEND leaves publication unconsumed for EINTR retry then blocks replay`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val interrupted = harness.runNotification(
                notifId = 101L,
                invocationId = 20L,
                publicationId = 21L,
                addFdErrno = NativeConstants.ENOENT,
            )
            assertEquals(1, interrupted.helperOpens)
            assertEquals(1, interrupted.addFdCalls)
            assertEquals(UserNotifReplyResult.NotificationGone, interrupted.replyOutcome)
            assertEquals(NotifResult.HANDLED, interrupted.notifResult)
            assertEquals(1, interrupted.closedHelperFds)

            val retry = harness.runNotification(notifId = 102L, invocationId = 20L, publicationId = 21L)
            assertEquals(1, retry.helperOpens)
            assertEquals(1, retry.addFdCalls)
            assertEquals(UserNotifReplyResult.Sent, retry.replyOutcome)
            assertEquals(NotifResult.HANDLED, retry.notifResult)

            val replay = harness.runNotification(notifId = 103L, invocationId = 20L, publicationId = 21L)
            assertEquals(0, replay.helperOpens)
            assertEquals(0, replay.addFdCalls)
            assertEquals(1, replay.sendCalls)
            assertEquals(-NativeConstants.EPERM, replay.sendError)
            assertEquals(NotifResult.HANDLED, replay.notifResult)
            harness.close()
        }
    }

    @Test
    fun `pre-ADDFD ID_VALID failure closes helper fd without consuming publication`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val invalidated = harness.runNotification(
                notifId = 201L,
                invocationId = 30L,
                publicationId = 31L,
                failIdValidOnAttempt = 2,
            )
            assertEquals(1, invalidated.helperOpens)
            assertEquals(0, invalidated.addFdCalls)
            assertEquals(1, invalidated.sendCalls)
            assertEquals(-NativeConstants.EPERM, invalidated.sendError)
            assertEquals(NotifResult.HANDLED, invalidated.notifResult)
            assertEquals(1, invalidated.closedHelperFds)

            val retry = harness.runNotification(notifId = 202L, invocationId = 30L, publicationId = 31L)
            assertEquals(1, retry.helperOpens)
            assertEquals(1, retry.addFdCalls)
            assertEquals(UserNotifReplyResult.Sent, retry.replyOutcome)
            assertEquals(NotifResult.HANDLED, retry.notifResult)
            harness.close()
        }
    }

    @Test
    fun `post-read ID_VALID exception still retires SupervisorOwnedFd via runWithRollback`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val result =
                runCatching {
                    harness.runNotification(
                        notifId = 250L,
                        invocationId = 35L,
                        publicationId = 36L,
                        throwIdValidOnAttempt = 2,
                    )
                }
            assertIs<IllegalStateException>(result.exceptionOrNull())
            assertEquals(1, harness.lastClosedHelperFds())
            harness.close()
        }
    }

    @Test
    fun `concurrent trap while Ready ADDFD has not completed fails closed and close clears inFlight`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val harness = SingleUseHarness(fixture)
            val pending = harness.prepareReadyAddFd(notifId = 301L, invocationId = 40L, publicationId = 41L)
            val concurrent = harness.runNotification(notifId = 302L, invocationId = 42L, publicationId = 43L)
            assertEquals(0, concurrent.helperOpens)
            assertEquals(0, concurrent.addFdCalls)
            assertEquals(1, concurrent.sendCalls)
            assertEquals(-NativeConstants.EPERM, concurrent.sendError)
            assertEquals(NotifResult.TERMINATE, concurrent.notifResult)

            // Closing the abandoned work closes its pending descriptor and clears inFlight without advancing consumption.
            pending.work.retire()
            assertEquals(1, pending.closeCalls.get())
            harness.close()
        }
    }

    private data class RunOutcome(
        val helperOpens: Int,
        val addFdCalls: Int,
        val sendCalls: Int,
        val sendError: Int,
        val sendFlags: Int,
        val replyOutcome: UserNotifReplyResult,
        val notifResult: NotifResult,
        val closedHelperFds: Int,
    )

    private class PendingWork(
        val work: dev.mazewall.platform.seccomp.daemon.NotificationWork,
        val closeCalls: AtomicInteger,
    )

    private class SingleUseHarness(
        fixture: ConfinedHelperControlTest.RelayFixture,
    ) : AutoCloseable {
        private val setup = fixture.connect()
        private val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000L }
        private val live: ConfinedHelperControlTest.RelayFixture.Connection
        private val admission: ConfinedHelperControl.LiveAdmission
        private val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(54002)
        private val helperFdCounter = AtomicInteger(54100)
        private val real = LinuxNative.snapshot()

        init {
            fixture.setup(setup, deadline)
            live = fixture.connect(holdClose = true)
            live.parent.send(livePrelude(fixture.manifest.binding, 1L), deadline)
            val accepted = assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(2, TimeUnit.SECONDS))
            admission = assertIs<ConfinedHelperControl.LiveAdmission>(accepted.admission)
            admission.attach(live.accepted)
        }

        private val lastClosed = AtomicInteger()

        fun lastClosedHelperFds(): Int = lastClosed.get()

        fun runNotification(
            notifId: Long,
            invocationId: Long,
            publicationId: Long,
            addFdErrno: Int? = null,
            failIdValidOnAttempt: Int? = null,
            throwIdValidOnAttempt: Int? = null,
        ): RunOutcome {
            val state = CallState(real, helperFdCounter.incrementAndGet(), invocationId, publicationId, addFdErrno, failIdValidOnAttempt, throwIdValidOnAttempt)
            val handler = LiveListenerHandler(listener, state.replies, state.native, delegatingAdmission(state), authorizeEffects = true)
            NativeArena.ofConfined().use { arena ->
                val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                val response = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                populateOpenNotif(notif, notifId)
                val work = with(arena) { handler.beginNotification(notif, response, listener, live.accepted, Deadline.afterMillis(5000)) }
                val ready =
                    try {
                        pollUntilReady(arena, work, state)
                    } finally {
                        lastClosed.set(state.closedHelperFds.get())
                    }
                val outcome = ready.reply()
                val effectiveResult = ready.onReplyResult(outcome)
                val sendError = response.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET)
                val sendFlags = response.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET)
                work.retire()
                return RunOutcome(
                    helperOpens = state.helperOpens.get(),
                    addFdCalls = state.addFdCalls.get(),
                    sendCalls = state.sendCalls.get(),
                    sendError = sendError,
                    sendFlags = sendFlags,
                    replyOutcome = outcome,
                    notifResult = effectiveResult,
                    closedHelperFds = state.closedHelperFds.get(),
                )
            }
        }

        fun prepareReadyAddFd(
            notifId: Long,
            invocationId: Long,
            publicationId: Long,
        ): PendingWork {
            val state = CallState(real, helperFdCounter.incrementAndGet(), invocationId, publicationId, null, null, null)
            val handler = LiveListenerHandler(listener, state.replies, state.native, delegatingAdmission(state), authorizeEffects = true)
            NativeArena.ofConfined().use { arena ->
                val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                val response = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                populateOpenNotif(notif, notifId)
                val work = with(arena) { handler.beginNotification(notif, response, listener, live.accepted, Deadline.afterMillis(5000)) }
                pollUntilReady(arena, work, state)
                return PendingWork(work, state.closedHelperFds)
            }
        }

        private fun delegatingAdmission(state: CallState): LiveNotificationAdmission =
            object : LiveNotificationAdmission {
                override fun begin(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Long? = admission.begin(candidate)

                override fun finish(
                    serial: Long,
                    success: Boolean,
                ): Boolean = admission.finish(serial, success)

                override fun admitPublication(
                    serial: Long,
                    invocationId: Long,
                    publicationId: Long,
                ): Boolean = admission.admitPublication(serial, invocationId, publicationId)

                override fun consumeAndFinish(
                    serial: Long,
                    invocationId: Long,
                    publicationId: Long,
                ): Boolean = admission.consumeAndFinish(serial, invocationId, publicationId)

                override fun beginLiveRead(
                    serial: Long,
                    purpose: HelperPurpose,
                    index: Int,
                    suffix: String,
                    deadline: ConfinedDeadline,
                    openFlags: Int,
                    openMode: Int,
                ): ConfinedReadExchange {
                    state.helperOpens.incrementAndGet()
                    val exchange = ConfinedReadExchange(
                        ConfinedReadRequest(
                            ConfinedBinding(HelperBinding(Pid(1), 1L, 1L, "a", "b"), "manifest"),
                            serial,
                            purpose,
                            index,
                            suffix,
                        ),
                        deadline,
                    )
                    state.exchange = exchange
                    return exchange
                }
            }

        private fun pollUntilReady(
            arena: NativeArena,
            work: dev.mazewall.platform.seccomp.daemon.NotificationWork,
            state: CallState,
        ): NotificationProgress.Ready {
            repeat(32) {
                val progress = with(arena) { work.poll() }
                if (progress is NotificationProgress.Ready) return progress
                val pending = state.exchange
                if (pending != null && !pending.result.isDone) {
                    pending.result.complete(SupervisorDescriptorResult.Opened(SupervisorOwnedFd(state.helperFd, state.fileSystem)))
                }
            }
            error("LiveNotificationWork did not reach Ready within poll budget")
        }

        private fun populateOpenNotif(
            notif: ManagedSegment,
            notifId: Long,
        ) {
            notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, notifId)
            notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 999)
            notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, Arch.AMD64[Syscall.OPEN])
            notif.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, Arch.AUDIT_ARCH_X86_64)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x2000L)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, NativeConstants.O_CLOEXEC.toLong())
        }

        override fun close() {
            live.close()
        }

        private fun livePrelude(
            binding: ConfinedBinding,
            serial: Long,
        ): ByteArray {
            val owner = binding.owner
            return ByteBuffer
                .allocate(1 + 4 + 4 + 8 + 8 + 32 * 3 + 4 + 8 * 3)
                .put(0xe5.toByte())
                .putInt(1)
                .putInt(owner.ownerPid.value)
                .putLong(owner.ownerStartTicks)
                .putLong(owner.domainGeneration)
                .put(HexFormat.of().parseHex(owner.resourceGeneration))
                .put(HexFormat.of().parseHex(owner.policyDigest))
                .put(HexFormat.of().parseHex(binding.manifestDigest))
                .putInt(owner.ownerPid.value)
                .putLong(1)
                .putLong(2)
                .putLong(serial)
                .array()
        }

        private inner class CallState(
            real: NativeEngine,
            helperFdNumber: Int,
            invocationId: Long,
            publicationId: Long,
            addFdErrno: Int?,
            failIdValidOnAttempt: Int?,
            throwIdValidOnAttempt: Int?,
        ) {
            val helperFd = TestFileDescriptors.replace<FileDescriptorRole.Generic>(helperFdNumber)
            val helperOpens = AtomicInteger()
            val addFdCalls = AtomicInteger()
            val sendCalls = AtomicInteger()
            val closedHelperFds = AtomicInteger()
            private val idValidCalls = AtomicInteger()
            var exchange: ConfinedReadExchange? = null
            private val sent = ByteArrayOutputStream()
            private var responseBytes = ByteArray(0)
            private var readOffset = 0

            val fileSystem: NativeFileSystem = object : NativeFileSystem by real.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (fd === helperFd) {
                        closedHelperFds.incrementAndGet()
                        fd.claimForClose()
                        LinuxNative.SyscallResult.Success(0L)
                    } else {
                        real.fileSystem.close(fd)
                    }
            }

            private val memory: NativeMemory = object : NativeMemory by real.memory {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val chunk = ByteArray(count.toInt())
                    ManagedSegment.copy(buf, 0, chunk, 0, chunk.size)
                    sent.writeBytes(chunk)
                    if (responseBytes.isEmpty() && sent.size() >= LiveObservationProtocol.REQUEST_BYTES) {
                        val req = sent.toByteArray().copyOfRange(0, LiveObservationProtocol.REQUEST_BYTES)
                        responseBytes = LiveObservationProtocol.authorizationResponse(
                            req,
                            LiveAuthorizationVerdict.AuthorizeRead(
                                HelperPurpose.Application,
                                0,
                                "allowed.txt",
                                NativeConstants.O_CLOEXEC,
                                invocationId,
                                publicationId,
                            ),
                        )
                    }
                    return LinuxNative.SyscallResult.Success(count)
                }

                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (readOffset >= responseBytes.size) {
                        return LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    }
                    val remaining = minOf(count.toInt(), responseBytes.size - readOffset)
                    val chunk = responseBytes.copyOfRange(readOffset, readOffset + remaining)
                    ManagedSegment.copy(chunk, 0, buf, 0, remaining)
                    readOffset += remaining
                    return LinuxNative.SyscallResult.Success(remaining.toLong())
                }
            }

            private val raw: RawSyscallOperations = object : RawSyscallOperations by real.raw {
                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                override fun poll(
                    fds: ManagedSegment,
                    nfds: Long,
                    timeout: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pfd = PollFdSegment.of(fds)
                    pfd.setRevents(pfd.getEvents())
                    return LinuxNative.SyscallResult.Success(1L)
                }

                override fun ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    request: Long,
                    arg: ManagedSegment,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = handleIoctl(request)

                override fun <P : IoctlPayload> ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    command: IoctlCommand<P>,
                    arg: TypedSegment<P>,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = handleIoctl(command.code)

                private fun handleIoctl(code: Long): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    when (code) {
                        IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID.code -> {
                            val attempt = idValidCalls.incrementAndGet()
                            if (throwIdValidOnAttempt != null && attempt == throwIdValidOnAttempt) {
                                throw IllegalStateException("injected post-read ID_VALID failure")
                            }
                            if (failIdValidOnAttempt != null && attempt == failIdValidOnAttempt) {
                                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD.code -> {
                            addFdCalls.incrementAndGet()
                            if (addFdErrno != null) {
                                LinuxNative.SyscallResult.Error(addFdErrno, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                            sendCalls.incrementAndGet()
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> LinuxNative.SyscallResult.Success(0L)
                    }
            }

            val native: NativeEngine = object : NativeEngine by real {
                override val raw = this@CallState.raw
                override val memory = this@CallState.memory
                override val fileSystem = this@CallState.fileSystem
            }

            val replies = SupervisorReplyInterpreter(native, listener)
        }
    }
}
