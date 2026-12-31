package dev.mazewall.platform.socket

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.IovecSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.MsghdrSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException

/**
 * Shared nonblocking Unix stream socket helpers: `O_NONBLOCK` configuration,
 * authoritative `poll(2)` revents classification, bounded readiness waits, and
 * full-frame read/write loops.
 */
@MazewallInternal
public class NonblockingUnixStream(
    private val raw: RawSyscallOperations,
    private val memory: NativeMemory,
    private val socket: FileDescriptor<*, FdState.Open, FdOwnership>,
    private val pollSliceMillis: Int = DEFAULT_POLL_SLICE_MS,
) {
    init {
        require(pollSliceMillis > 0) { "pollSliceMillis must be positive" }
    }

    public fun awaitReady(
        event: Short,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onPollFailure: (String) -> Nothing,
    ) {
        NativeArena.ofConfined().use { arena ->
            awaitReady(event, deadline, checkAbort, onTimeout, onPollFailure, arena.allocate(Layouts.POLLFD))
        }
    }

    public fun awaitReady(
        event: Short,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onPollFailure: (String) -> Nothing,
        reusablePollFd: ManagedSegment,
    ) {
        val pfd = PollFdSegment.of(reusablePollFd)
        pfd.setFd(socket.value)
        pfd.setEvents(event)
        while (true) {
            if (pollOnce(reusablePollFd, event, deadline, checkAbort, onTimeout, onPollFailure)) return
        }
    }

    private fun pollOnce(
        pfdSegment: ManagedSegment,
        event: Short,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onPollFailure: (String) -> Nothing,
    ): Boolean {
        val pfd = PollFdSegment.of(pfdSegment)
        checkAbort()
        val timeoutMs = computeTimeoutMillis(deadline, onTimeout)
        pfd.setRevents(0)
        return when (val result = raw.poll(pfd.managed, 1, timeoutMs)) {
            is LinuxNative.SyscallResult.Error -> {
                if (result.errno != NativeConstants.EINTR) onPollFailure("poll errno=${result.errno}")
                false
            }
            is LinuxNative.SyscallResult.Success -> {
                if (result.value <= 0L) return false
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                if (!isPollEventReady(pfd.getRevents().toInt(), event)) {
                    onPollFailure("poll unexpected revents=${pfd.getRevents()}")
                }
                true
            }
        }
    }

    private fun computeTimeoutMillis(
        deadline: Deadline?,
        onTimeout: () -> Nothing,
    ): Int {
        if (deadline == null) return pollSliceMillis
        val remaining = deadline.remainingMillis()
        if (remaining <= 0) onTimeout()
        return minOf(remaining, pollSliceMillis)
    }

    public fun writeAll(
        bytes: ByteArray,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ) {
        if (bytes.isEmpty()) return
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(bytes.size.toLong())
            ManagedSegment.copy(bytes, 0, buffer, 0L, bytes.size)
            var position = 0
            while (position < bytes.size) {
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                val remaining = bytes.size - position
                val slice = buffer.asSlice(position.toLong(), remaining.toLong())
                val moved = when (val result = memory.write(socket, slice, slice.byteSize())) {
                    is LinuxNative.SyscallResult.Success -> validateTransfer(result.value, remaining, onIoFailure)
                    is LinuxNative.SyscallResult.Error -> retryOptimistic(result.errno, NativeConstants.POLLOUT, deadline, checkAbort, onTimeout, onIoFailure)
                }
                position += moved
            }
        }
    }

    public fun writeVectored(
        header: ByteArray,
        payload: ByteArray,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
        startOffset: Int = 0,
    ) {
        val total = header.size + payload.size
        require(startOffset in 0..total) { "startOffset $startOffset out of 0..$total" }
        if (startOffset == total) return
        val slice = vectoredSlice(header, payload, startOffset)
        NativeArena.ofConfined().use { arena ->
            val hSeg = copyRangeOrNull(arena, header, slice.headerStart, slice.headerLen)
            val pSeg = copyRangeOrNull(arena, payload, slice.payloadStart, slice.payloadLen)
            val iovSeg = arena.allocate(SupervisorSocketUtils.IOVEC_BYTE_SIZE * slice.maxIov)
            var position = 0
            while (position < slice.remainingTotal) {
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                val iovcnt = SupervisorSocketUtils.populateWriteIov(iovSeg, hSeg, slice.headerLen, pSeg, slice.payloadLen, position)
                position += writevOnce(iovSeg, iovcnt, slice.remainingTotal - position, deadline, checkAbort, onTimeout, onIoFailure)
            }
        }
    }

    private fun writevOnce(
        iovSeg: ManagedSegment,
        iovcnt: Int,
        remaining: Int,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): Int =
        when (val result = memory.writev(socket, iovSeg, iovcnt)) {
            is LinuxNative.SyscallResult.Success -> validateTransfer(result.value, remaining, onIoFailure)
            is LinuxNative.SyscallResult.Error -> retryOptimistic(result.errno, NativeConstants.POLLOUT, deadline, checkAbort, onTimeout, onIoFailure)
        }

    public fun readExact(
        size: Int,
        deadline: Deadline?,
        idleAllowed: Boolean,
        checkAbort: () -> Unit,
        onTimeout: (idle: Boolean) -> Nothing,
        onIdlePeerClosed: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(size.toLong())
            var position = 0
            while (position < size) {
                val beforeFrame = idleAllowed && position == 0
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout(beforeFrame)
                val remaining = size - position
                val slice = buffer.asSlice(position.toLong(), remaining.toLong())
                val moved = when (val result = memory.read(socket, slice, slice.byteSize())) {
                    is LinuxNative.SyscallResult.Success -> handleReadSuccess(result.value, remaining, beforeFrame, onIdlePeerClosed, onIoFailure)
                    is LinuxNative.SyscallResult.Error ->
                        retryOptimistic(result.errno, NativeConstants.POLLIN, deadline, checkAbort, { onTimeout(beforeFrame) }, onIoFailure)
                }
                position += moved
            }
            ManagedSegment.copy(buffer, 0L, bytes, 0, size)
        }
        return bytes
    }

    /**
     * Deadline-aware `sendmsg(MSG_DONTWAIT | MSG_NOSIGNAL)` loop for exact frame transmission
     * over a non-blocking `AF_UNIX` stream socket.
     */
    public fun sendAll(
        networking: NativeNetworking,
        bytes: ByteArray,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ) {
        if (bytes.isEmpty()) return
        NativeArena.ofConfined().use { arena ->
            val data = arena.allocate(bytes.size.toLong())
            ManagedSegment.copy(bytes, 0, data, 0L, bytes.size)
            val iov = with(arena) { IovecSegment.allocate() }
            val message = with(arena) { MsghdrSegment.allocate() }
            message.setMsgIov(iov.managed.unwrap)
            message.setMsgIovlen(1)
            var sent = 0
            while (sent < bytes.size) {
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                val remaining = bytes.size - sent
                iov.setIovBase(data.asSlice(sent.toLong(), remaining.toLong()).unwrap)
                iov.setIovLen(remaining.toLong())
                val moved =
                    when (val result = networking.sendmsg(socket, message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_NOSIGNAL)) {
                        is LinuxNative.SyscallResult.Success -> validateTransfer(result.value, remaining, onIoFailure)
                        is LinuxNative.SyscallResult.Error ->
                            retryOptimistic(result.errno, NativeConstants.POLLOUT, deadline, checkAbort, onTimeout, onIoFailure)
                    }
                sent += moved
            }
        }
    }

    /**
     * Deadline-aware `recvmsg(MSG_DONTWAIT | MSG_CMSG_CLOEXEC)` loop that rejects unexpected
     * ancillary control messages (closing any received rights before throwing).
     */
    public fun recvExact(
        networking: NativeNetworking,
        fileSystem: NativeFileSystem,
        size: Int,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        val zeroControl = ByteArray(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE.toInt())
        NativeArena.ofConfined().use { arena ->
            val data = arena.allocate(size.toLong())
            val control = arena.allocate(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE)
            val iov = with(arena) { IovecSegment.allocate() }
            val message = with(arena) { MsghdrSegment.allocate() }
            message.setMsgIov(iov.managed.unwrap)
            message.setMsgIovlen(1)
            message.setMsgControl(control.unwrap)
            var received = 0
            while (received < size) {
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                val remaining = size - received
                iov.setIovBase(data.asSlice(received.toLong(), remaining.toLong()).unwrap)
                iov.setIovLen(remaining.toLong())
                ManagedSegment.copy(zeroControl, 0, control, 0L, zeroControl.size)
                message.setMsgControllen(control.byteSize())
                message.setMsgFlags(0)
                val result = networking.recvmsg(socket, message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_CMSG_CLOEXEC)
                if (result is LinuxNative.SyscallResult.Success) {
                    SupervisorSocketUtils.rejectUnexpectedAncillary(message, control.unwrap, fileSystem)
                }
                val moved =
                    when (result) {
                        is LinuxNative.SyscallResult.Success -> validateTransfer(result.value, remaining, onIoFailure)
                        is LinuxNative.SyscallResult.Error ->
                            retryOptimistic(result.errno, NativeConstants.POLLIN, deadline, checkAbort, onTimeout, onIoFailure)
                    }
                received += moved
            }
            ManagedSegment.copy(data, 0L, bytes, 0, size)
        }
        return bytes
    }

    /** Deadline-aware `SCM_RIGHTS` single-descriptor send helper. */
    public fun sendFd(
        networking: NativeNetworking,
        unixSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        descriptor: FileDescriptor<*, FdState.Open, FdOwnership>,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ) {
        check(descriptor.isLiveForIo()) { "Transfer descriptor is not live" }
        val sent =
            SupervisorSocketUtils.sendDescriptor(unixSocket, descriptor, networking) {
                awaitReady(NativeConstants.POLLOUT, deadline, checkAbort, onTimeout, onIoFailure)
            }
        if (!sent) onIoFailure("sendFd failed")
    }

    /**
     * Deadline-aware `SCM_RIGHTS` single-descriptor receive helper validating the
     * accompanying single zero byte and returning an owned descriptor of [role].
     */
    public fun <R : FileDescriptorRole> recvFd(
        networking: NativeNetworking,
        fileSystem: NativeFileSystem,
        role: R,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
        val zeroControl = ByteArray(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE.toInt())
        return NativeArena.ofConfined().use { arena ->
            val data = arena.allocate(1L)
            val control = arena.allocate(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE)
            val iov = with(arena) { IovecSegment.allocate() }
            iov.setIovBase(data.unwrap)
            iov.setIovLen(1L)
            val message = with(arena) { MsghdrSegment.allocate() }
            message.setMsgIov(iov.managed.unwrap)
            message.setMsgIovlen(1L)
            message.setMsgControl(control.unwrap)
            var received: FileDescriptor<R, FdState.Open, FdOwnership.Owned>? = null
            while (received == null) {
                checkAbort()
                if (deadline != null && deadline.isExpired()) onTimeout()
                ManagedSegment.copy(zeroControl, 0, control, 0L, zeroControl.size)
                message.setMsgControllen(control.byteSize())
                message.setMsgFlags(0)
                val result = networking.recvmsg(socket, message.managed, NativeConstants.MSG_DONTWAIT or NativeConstants.MSG_CMSG_CLOEXEC)
                when (result) {
                    is LinuxNative.SyscallResult.Error -> {
                        val _ = retryOptimistic(result.errno, NativeConstants.POLLIN, deadline, checkAbort, onTimeout, onIoFailure)
                    }
                    is LinuxNative.SyscallResult.Success -> {
                        val fd =
                            SupervisorSocketUtils.validateReceivedDescriptor(result.value, message, control.unwrap, role, fileSystem)
                                ?: onIoFailure("malformed SCM_RIGHTS receipt")
                        if (data.readByte(0L) != 0.toByte()) {
                            fd.closeOwnedResource(fd, fileSystem)
                            throw IOException("Invalid SCM_RIGHTS marker byte")
                        }
                        received = fd
                    }
                }
            }
            received
        }
    }

    private fun handleReadSuccess(
        count: Long,
        remaining: Int,
        beforeFrame: Boolean,
        onIdlePeerClosed: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): Int {
        if (count == 0L && beforeFrame) onIdlePeerClosed()
        return validateTransfer(count, remaining, onIoFailure)
    }

    private fun validateTransfer(
        count: Long,
        remaining: Int,
        onIoFailure: (String) -> Nothing,
    ): Int {
        if (count <= 0L || count > remaining.toLong()) onIoFailure("transfer count=$count remaining=$remaining")
        return count.toInt()
    }

    private fun retryOptimistic(
        errno: Int,
        event: Short,
        deadline: Deadline?,
        checkAbort: () -> Unit,
        onTimeout: () -> Nothing,
        onIoFailure: (String) -> Nothing,
    ): Int {
        when (errno) {
            NativeConstants.EINTR -> Unit
            NativeConstants.EAGAIN -> awaitReady(event, deadline, checkAbort, onTimeout, onIoFailure)
            else -> onIoFailure("transfer errno=$errno")
        }
        return 0
    }

    public companion object {
        public const val DEFAULT_POLL_SLICE_MS: Int = 50
        private const val CLOCK_MONOTONIC_ID: Int = 1
        private const val NANOS_PER_SECOND: Long = 1_000_000_000L
        private val POLL_INVALID = NativeConstants.POLLNVAL.toInt()
        private val POLL_ERROR_OR_HANGUP = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt()

        /** Reads `CLOCK_MONOTONIC` nanoseconds using the canonical [Layouts.TIMESPEC] struct layout. */
        public fun readMonotonicNanos(raw: RawSyscallOperations): Long =
            NativeArena.ofConfined().use { arena ->
                val timespec = arena.allocate(Layouts.TIMESPEC)
                val status =
                    raw
                        .syscall(
                            Arch.current()[Syscall.CLOCK_GETTIME].toLong(),
                            NativeArg.IntArg(CLOCK_MONOTONIC_ID),
                            NativeArg.MemoryArg(timespec),
                        ).getOrThrow("clock_gettime(CLOCK_MONOTONIC)")
                check(status == 0L) { "Invalid clock_gettime return value: $status" }
                val seconds = timespec.readLong(Layouts.TIMESPEC_SEC_OFFSET)
                val nanos = timespec.readLong(Layouts.TIMESPEC_NSEC_OFFSET)
                require(seconds >= 0L && nanos in 0L until NANOS_PER_SECOND) {
                    "Invalid CLOCK_MONOTONIC timespec: sec=$seconds nsec=$nanos"
                }
                Math.addExact(Math.multiplyExact(seconds, NANOS_PER_SECOND), nanos)
            }

        public data class VectoredSlice(
            public val headerStart: Int,
            public val headerLen: Int,
            public val payloadStart: Int,
            public val payloadLen: Int,
        ) {
            public val remainingTotal: Int get() = headerLen + payloadLen
            public val maxIov: Int get() = (if (headerLen > 0) 1 else 0) + (if (payloadLen > 0) 1 else 0)
        }

        public fun vectoredSlice(
            header: ByteArray,
            payload: ByteArray,
            startOffset: Int,
        ): VectoredSlice {
            val total = header.size + payload.size
            require(startOffset in 0..total) { "startOffset $startOffset out of 0..$total" }
            val hStart = minOf(startOffset, header.size)
            val pStart = if (startOffset > header.size) startOffset - header.size else 0
            return VectoredSlice(hStart, header.size - hStart, pStart, payload.size - pStart)
        }

        public fun copyRangeOrNull(
            arena: NativeArena,
            bytes: ByteArray,
            start: Int,
            length: Int,
        ): ManagedSegment? =
            if (length > 0) {
                arena.allocate(length.toLong()).also { ManagedSegment.copy(bytes, start, it, 0L, length) }
            } else {
                null
            }

        public fun setNonblocking(
            raw: RawSyscallOperations,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            when (val flags = raw.fcntl(fd, NativeConstants.F_GETFL, 0)) {
                is LinuxNative.SyscallResult.Error -> flags
                is LinuxNative.SyscallResult.Success -> raw.fcntl(fd, NativeConstants.F_SETFL, flags.value or NativeConstants.O_NONBLOCK)
            }

        /**
         * Authoritative `poll(2)` readiness classification:
         * 1. `POLLNVAL` is always fatal (invalid descriptor, never readable or writable).
         * 2. `POLLIN` when waiting for `POLLIN` is ready even alongside `POLLHUP` or `POLLERR`:
         *    on Linux `AF_UNIX` streams, a peer that sends a final frame and closes while unread
         *    bytes remain in its own receive queue sets `POLLIN | POLLERR | POLLHUP` (`revents=25`).
         *    Letting `read(2)` proceed drains buffered peer data first and then surfaces
         *    `ECONNRESET` or EOF fail-closed.
         * 3. `POLLERR` or `POLLHUP` without readable `POLLIN` (including all `POLLOUT` waits) is fatal.
         * 4. Otherwise the expected event bit must be set.
         */
        public fun isPollEventReady(
            reventsRaw: Int,
            expectedEvent: Short,
        ): Boolean =
            when {
                (reventsRaw and POLL_INVALID) != 0 -> false
                expectedEvent == NativeConstants.POLLIN && (reventsRaw and NativeConstants.POLLIN.toInt()) != 0 -> true
                (reventsRaw and POLL_ERROR_OR_HANGUP) != 0 -> false
                else -> (reventsRaw and expectedEvent.toInt()) != 0
            }
    }
}
