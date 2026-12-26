package io.mazewall.platform.socket

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal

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
            val pfd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
            pfd.setFd(socket.value)
            pfd.setEvents(event)
            while (true) {
                if (pollOnce(pfd.managed, event, deadline, checkAbort, onTimeout, onPollFailure)) return
            }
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
        private val POLL_INVALID = NativeConstants.POLLNVAL.toInt()
        private val POLL_ERROR_OR_HANGUP = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt()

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
