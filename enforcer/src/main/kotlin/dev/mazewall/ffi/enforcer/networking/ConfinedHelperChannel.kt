package dev.mazewall.ffi.enforcer.networking

import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection
import dev.mazewall.enforcer.internal.supervisor.ConfinedRejectReason
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ConfinedSegment
import dev.mazewall.ffi.memory.IovecSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.MsghdrSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.io.EOFException
import java.io.IOException
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException

/** Called only by the connection's retained I/O owner; descriptor closure belongs to its lifetime. */
internal class ConfinedHelperChannel(
    private val native: NativeEngine,
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val cancelled: () -> Boolean,
    private val healthy: () -> Boolean,
    private val ownerPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>? = null,
) {
    data class ReceivedFrame(
        val frame: ConfinedHelperProtocol.Frame,
        val localDeadline: ConfinedDeadline,
    )

    /** The connection owner verifies the common time domain before accepting wire deadlines. */
    fun receiveFrame(localCap: ConfinedDeadline): ReceivedFrame =
        exchange {
        val bytes = receive(ConfinedHelperProtocol.HEADER_BYTES, localCap)
        val header = ConfinedHelperProtocol.header(bytes)
        val deadline = localCap.accept(header.deadline, guard(localCap))
        val payload = receive(header.payloadBytes, deadline)
        ReceivedFrame(ConfinedHelperProtocol.decode(bytes + payload), deadline)
    }

    fun pollFrame(localCap: ConfinedDeadline? = null): ReceivedFrame? =
        exchange {
        val cap = localCap ?: ConfinedDeadline.mint(native) { 5_000_000_000L }
        if (poll(NativeConstants.POLLIN, cap)) receiveFrame(cap) else null
    }

    /** Idle readiness may expire without consuming any bytes or terminating the channel. */
    fun pollObservationInput(localCap: ConfinedDeadline): Boolean =
        exchange {
            try {
                poll(NativeConstants.POLLIN, localCap)
            } catch (_: TimeoutException) {
                false
            }
        }

    fun sendFrame(
        frame: ConfinedHelperProtocol.Frame,
        localCap: ConfinedDeadline = frame.deadline,
    ): Unit =
        exchange {
        send(ConfinedHelperProtocol.encode(frame), localCap.accept(frame.deadline, guard(localCap)))
    }

    private var terminal = false

    /** Stage waits use the same native clock and terminal checks as socket effects. */
    @IgnorableReturnValue
    fun checkDeadline(deadline: ConfinedDeadline): Long = exchange { guard(deadline) }

    /** AF_UNIX backlog retries stay on the acquired nonblocking socket and never renew the cap. */
    fun connect(
        socketPath: String,
        deadline: ConfinedDeadline,
    ): Unit =
        exchange {
            require(socketPath.isNotEmpty() && '\u0000' !in socketPath) { "Invalid helper socket path" }
            NativeArena.ofConfined().use { arena ->
                val address = SupervisorSocketUtils.setupSockAddrUn(arena, socketPath)
                var connected = false
                while (!connected) {
                    guard(deadline)
                    val result = native.networking.connect(socket, address.managed, SupervisorSocketUtils.SOCKADDR_UN_SIZE)
                    val value = progress(result, "connect helper control")
                    val now = guard(deadline)
                    if (value == null) {
                        // A backlog-full UNIX socket is not connecting; POLLOUT/HUP is not success.
                        val wait = native.raw.poll(address.managed, 0, deadline.pollMillis(now))
                        val _ = progress(wait, "wait for helper control backlog")
                        guard(deadline)
                    } else {
                        check(value == 0L) { "Invalid helper connect result" }
                        connected = true
                    }
                }
            }
        }

    /** recvfrom(MSG_PEEK) leaves SCM_RIGHTS queued; recvmsg(MSG_PEEK) would acquire duplicates. */
    fun peekByte(deadline: ConfinedDeadline): Int =
        exchange {
            NativeArena.ofConfined().use { arena ->
                val byte = arena.allocate(1)
                var observed: Int? = null
                while (observed == null) {
                    await(NativeConstants.POLLIN, deadline)
                    guard(deadline)
                    val result = native.raw.syscall(
                        Arch.current()[Syscall.RECVFROM].toLong(),
                        NativeArg.FdArg(socket),
                        NativeArg.MemoryArg(byte),
                        NativeArg.LongArg(1),
                        NativeArg.IntArg(NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_PEEK),
                        NativeArg.NullArg,
                        NativeArg.NullArg,
                    )
                    val count = progress(result, "peek helper control byte")
                    guard(deadline)
                    when (count) {
                        null -> Unit
                        0L -> throw EOFException("Helper peer closed before control prelude")
                        1L -> observed = byte.readByte(0).toInt() and BYTE_MASK
                        else -> throw IOException("Invalid helper peek progress: $count")
                    }
                }
                observed
            }
        }

    init {
        check(socket.isLiveForIo()) { "Helper socket has retired" }
        check(NonblockingUnixStream.setNonblocking(native.raw, socket).helperValue("set nonblocking helper socket") == 0L)
    }

    fun sendDescriptor(
        owner: SupervisorOwnedFd,
        deadline: ConfinedDeadline,
    ): Unit =
        exchange {
        check(owner.handle.isLiveForIo()) { "Helper transfer owner retired" }
        // Preserve native failure identity through the legacy Boolean utility's checked boundary.
        val checked = object : NativeNetworking by native.networking {
            override fun sendmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val result = native.networking.sendmsg(sockfd, msg, flags)
                val _ = progress(result, "send helper descriptor")
                guard(deadline)
                return result
            }
        }
        val sent = SupervisorSocketUtils.sendDescriptor(socket, owner.handle, checked) {
            await(NativeConstants.POLLOUT, deadline)
            guard(deadline)
        }
        if (!sent) throw IOException("Invalid helper descriptor send")
    }

    fun receiveDescriptor(deadline: ConfinedDeadline): SupervisorOwnedFd =
        exchange {
        NativeArena.ofConfined().use { scope ->
            val arena = scope.arena
            val data = arena.allocate(1)
            val control = arena.allocate(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE)
            val iov = with(arena) { IovecSegment.allocate() }
            iov.setIovBase(data)
            iov.setIovLen(1)
            val message = with(arena) { MsghdrSegment.allocate() }
            message.setMsgIov(iov.managed.unwrap)
            message.setMsgIovlen(1)
            message.setMsgControl(control)
            var received: SupervisorOwnedFd? = null
            while (received == null) {
                await(NativeConstants.POLLIN, deadline)
                control.fill(0)
                message.setMsgControllen(control.byteSize())
                message.setMsgFlags(0)
                guard(deadline)
                val result = native.networking.recvmsg(socket, message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_CMSG_CLOEXEC)
                val count = progress(result, "receive helper descriptor")
                if (count != null) {
                    val descriptor = SupervisorSocketUtils.validateReceivedDescriptor(count, message, control, FileDescriptorRole.Generic, native.fileSystem)
                        ?: throw IOException("Malformed helper descriptor receipt")
                    val owner = SupervisorOwnedFd(descriptor, native.fileSystem)
                    received = ResourceRetirement.runWithRollback({
                        if (data.get(ValueLayout.JAVA_BYTE, 0) != 0.toByte()) throw IOException("Invalid helper descriptor byte")
                        guard(deadline)
                        owner
                    }, owner::retire)
                } else {
                    guard(deadline)
                }
            }
            received
        }
    }

    fun send(
        bytes: ByteArray,
        deadline: ConfinedDeadline,
    ): Unit =
        exchange {
        require(bytes.size in 1..MAX_FRAME_BYTES) { "Helper write exceeds frame bound" }
        NativeArena.ofConfined().use { scope ->
            val arena = scope.arena
            val data = arena.allocate(bytes.size.toLong())
            MemorySegment.copy(bytes, 0, data, ValueLayout.JAVA_BYTE, 0, bytes.size)
            val iov = with(arena) { IovecSegment.allocate() }
            val message = with(arena) { MsghdrSegment.allocate() }
            message.setMsgIov(iov.managed.unwrap)
            message.setMsgIovlen(1)
            var sent = 0
            while (sent < bytes.size) {
                await(NativeConstants.POLLOUT, deadline)
                iov.setIovBase(data.asSlice(sent.toLong()))
                iov.setIovLen((bytes.size - sent).toLong())
                guard(deadline)
                val result = native.networking.sendmsg(socket, message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_NOSIGNAL)
                val count = progress(result, "send helper frame")
                guard(deadline)
                if (count == null) continue
                if (count !in 1..(bytes.size - sent).toLong()) throw IOException("Invalid helper send progress: $count")
                sent += count.toInt()
            }
        }
    }

    private class ReceiveBuffer(
        val data: MemorySegment,
        val control: MemorySegment,
        val iov: IovecSegment,
        val message: MsghdrSegment,
        val size: Int,
    )

    fun receive(
        size: Int,
        deadline: ConfinedDeadline,
    ): ByteArray =
        exchange {
            require(size in 1..MAX_FRAME_BYTES) { "Helper read exceeds frame bound" }
            NativeArena.ofConfined().use { scope ->
                val arena = scope.arena
                val buffer = ReceiveBuffer(
                    data = arena.allocate(size.toLong()),
                    control = arena.allocate(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE),
                    iov = with(arena) { IovecSegment.allocate() },
                    message = with(arena) { MsghdrSegment.allocate() },
                    size = size,
                )
                buffer.message.setMsgIov(buffer.iov.managed.unwrap)
                buffer.message.setMsgIovlen(1)
                buffer.message.setMsgControl(buffer.control)
                var received = 0
                while (received < size) {
                    received += receiveChunk(buffer, received, deadline)
                }
                buffer.data.toArray(ValueLayout.JAVA_BYTE)
            }
        }

    private fun receiveChunk(
        buffer: ReceiveBuffer,
        received: Int,
        deadline: ConfinedDeadline,
    ): Int {
        await(NativeConstants.POLLIN, deadline)
        buffer.iov.setIovBase(buffer.data.asSlice(received.toLong()))
        buffer.iov.setIovLen((buffer.size - received).toLong())
        buffer.control.fill(0)
        buffer.message.setMsgControllen(buffer.control.byteSize())
        buffer.message.setMsgFlags(0)
        guard(deadline)
        val result = native.networking.recvmsg(socket, buffer.message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_CMSG_CLOEXEC)
        // Successful recvmsg already owns received rights, even if cancellation won meanwhile.
        if (result is LinuxNative.SyscallResult.Success) SupervisorSocketUtils.rejectUnexpectedAncillary(buffer.message, buffer.control, native.fileSystem)
        val count = progress(result, "receive helper frame")
        guard(deadline)
        return when {
            count == null -> 0
            count == 0L -> throw EOFException("Helper peer closed during frame")
            count !in 1..(buffer.size - received).toLong() -> throw IOException("Invalid helper receive progress: $count")
            else -> count.toInt()
        }
    }

    private fun await(
        events: Short,
        deadline: ConfinedDeadline,
    ) {
        while (!poll(events, deadline)) {
            // EINTR/EAGAIN and idle readiness reuse the original operation cap.
        }
    }

    private fun poll(
        events: Short,
        deadline: ConfinedDeadline,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val pidfd = ownerPidfd
            val nfds = if (pidfd != null) 2L else 1L
            val entrySize = Layouts.POLLFD.byteSize()
            val fds = arena.arena.allocate(entrySize * nfds, Layouts.POLLFD.byteAlignment())
            val fdsManaged = ConfinedSegment(fds)
            val sockPoll = PollFdSegment.of(ConfinedSegment(fds.asSlice(0L, entrySize)))
            sockPoll.setFd(socket.value)
            sockPoll.setEvents(events)
            sockPoll.setRevents(0)
            val ownerPoll =
                pidfd?.let {
                    PollFdSegment.of(ConfinedSegment(fds.asSlice(entrySize, entrySize))).apply {
                        setFd(it.value)
                        setEvents(NativeConstants.POLLIN)
                        setRevents(0)
                    }
                }
            val now = guard(deadline)
            val result = native.raw.poll(fdsManaged, nfds, deadline.pollMillis(now))
            val count = progress(result, "poll helper channel")
            guard(deadline)
            if (ownerPoll != null && ownerPoll.getRevents().toInt() != 0) {
                throw IOException("Confined helper owner exited")
            }
            if (count == null || count == 0L) return@use false
            if (count != 1L || !NonblockingUnixStream.isPollEventReady(sockPoll.getRevents().toInt(), events)) throw IOException("Helper channel poll failed")
            true
        }

    @IgnorableReturnValue
    private fun guard(deadline: ConfinedDeadline): Long {
        if (cancelled()) throw CancellationException("Confined helper cancelled")
        if (!healthy()) throw IOException("Confined helper peer retired")
        check(socket.isLiveForIo()) { "Helper channel owner retired during I/O" }
        return ConfinedDeadline.now(native).also { deadline.remainingNanos(it) }
    }

    private fun progress(
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        operation: String,
    ): Long? =
        when (result) {
        is LinuxNative.SyscallResult.Success -> result.value
        is LinuxNative.SyscallResult.Error -> if (result.errno == NativeConstants.EINTR || result.errno == NativeConstants.EAGAIN) null else result.helperValue(operation)
    }

    private inline fun <T> exchange(action: () -> T): T {
        check(!terminal) { "Confined helper channel is terminal" }
        var completed = false
        try {
            return action().also { completed = true }
        } finally {
            if (!completed) terminal = true
        }
    }

    private companion object {
        const val BYTE_MASK = 0xff
        const val MAX_FRAME_BYTES = 65536 + 15
    }
}

internal data class ConfinedDeadline(
    val nanos: Long,
) {
    init {
        require(nanos > 0) { "Confined deadline must be positive" }
    }

    fun accept(
        offered: ConfinedDeadline,
        now: Long,
    ): ConfinedDeadline {
        remainingNanos(now)
        require(offered.remainingNanos(now) <= MAX_NANOS) { "Offered helper deadline is too distant" }
        return ConfinedDeadline(minOf(nanos, offered.nanos))
    }

    @IgnorableReturnValue
    fun remainingNanos(now: Long): Long {
        require(now >= 0) { "Invalid monotonic observation" }
        if (now >= nanos) throw TimeoutException("Confined helper deadline expired")
        return nanos - now
    }

    fun pollMillis(now: Long): Int = ((minOf(remainingNanos(now), MAX_POLL_NANOS) + NANOS_PER_MILLI - 1) / NANOS_PER_MILLI).toInt()

    companion object {
        private const val MAX_NANOS = 5_000_000_000L
        private const val MAX_POLL_NANOS = 25_000_000L
        private const val NANOS_PER_MILLI = 1_000_000L

        fun mint(
            native: NativeEngine,
            remainingNanos: () -> Long,
        ): ConfinedDeadline {
            val before = remainingNanos()
            if (before <= 0) throw TimeoutException("No helper preparation budget")
            val now = now(native)
            val after = remainingNanos()
            requireRemainingAfterClock(after)
            return try {
                ConfinedDeadline(Math.addExact(now, minOf(MAX_NANOS, before, after)))
            } catch (failure: ArithmeticException) {
                throw ConfinedHelperRejection.classify(failure, ConfinedRejectReason.RuntimeClosure)
            }
        }

        private fun requireRemainingAfterClock(remaining: Long) {
            if (remaining <= 0) throw TimeoutException("Helper preparation budget exhausted during clock observation")
        }

        // SUPPRESSION-RATIONALE: [host-boundary] Helper monotonic clock read failures classify fail-closed as RuntimeClosure.
        @Suppress("TooGenericExceptionCaught")
        fun now(native: NativeEngine): Long =
            try {
                NonblockingUnixStream.readMonotonicNanos(native.raw)
            } catch (syscallFailure: NativeSyscallException) {
                throw ConfinedHelperRejection.nativeFailure("helper CLOCK_MONOTONIC", syscallFailure.errno).also {
                    it.addSuppressed(syscallFailure)
                }
            } catch (expectedClockFailure: Exception) {
                throw ConfinedHelperRejection.classify(expectedClockFailure, ConfinedRejectReason.RuntimeClosure)
            }
    }
}

internal fun LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>.helperValue(operation: String): Long =
    when (this) {
    is LinuxNative.SyscallResult.Success -> value
    is LinuxNative.SyscallResult.Error -> throw ConfinedHelperRejection.nativeFailure(operation, errno)
}
