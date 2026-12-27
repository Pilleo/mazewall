package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.DecodedOpenFlags
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.OpenAccessMode
import io.mazewall.ffi.OpenFlagBit
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.ffi.ProfilerFfiLayouts
import io.mazewall.profiler.internal.SockaddrDecoder
import io.mazewall.profiler.internal.engine.OpenHowFlagDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder

// @ref: docs/architecture/proposal-testing-profiler.md

internal class PayloadSample(
    val previewBytes: ByteArray,
    val looksLikeTlsAppData: Boolean,
)

/**
 * Reads path operands, socket target addresses, `timespec` timeouts, and flat or scatter-gather
 * (`writev`, `pwritev`, `pwritev2`, `sendmsg`) write payloads safely via `process_vm_readv`.
 */
internal class PayloadMemoryReader(
    private val memoryReader: TraceeMemoryReader,
) {
    context(arena: NativeArena)
    fun readPathOperand(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
    ): String? {
        val ptr = pathOperandPointer(syscall, args)
        if (ptr == 0L) return null
        return try {
            memoryReader.readString(tid, ptr)
        } catch (_: TraceeMemoryReader.TruncatedStringException) {
            null
        }
    }

    context(arena: NativeArena)
    fun readSocketTarget(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
    ): NetworkEndpoint? {
        val target = socketTargetPointer(tid, syscall, args) ?: return null
        val (ptr, len) = target
        val bytes =
            if (ptr == 0L || len !in MIN_SOCKADDR_LEN..SockaddrDecoder.MAX_BYTES) {
                null
            } else {
                memoryReader.readBytes(tid, ptr, len)
            }
        val decoded = bytes?.let { SockaddrDecoder.decode(it) }
        return if (decoded is ConnectResolution.Resolved) decoded.endpoint else null
    }

    context(arena: NativeArena)
    fun readWritePayload(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
        maxBytes: Int = DEFAULT_MAX_PAYLOAD_BYTES,
    ): PayloadSample? {
        val limit = maxBytes.coerceIn(1, HARD_MAX_PAYLOAD_BYTES)
        val raw =
            when (syscall) {
                ObservedTestSyscall.WRITE,
                ObservedTestSyscall.SENDTO,
                ObservedTestSyscall.PWRITE64,
                -> readFlatBuffer(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L }, limit)
                ObservedTestSyscall.WRITEV,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PWRITEV2,
                -> readIovecArray(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L }, limit)
                ObservedTestSyscall.SENDMSG -> readSendmsgPayload(tid, args.getOrElse(1) { 0L }, limit)
                ObservedTestSyscall.SOCKET,
                ObservedTestSyscall.CONNECT,
                ObservedTestSyscall.ACCEPT,
                ObservedTestSyscall.ACCEPT4,
                ObservedTestSyscall.RECVFROM,
                ObservedTestSyscall.RECVMSG,
                ObservedTestSyscall.READ,
                ObservedTestSyscall.READV,
                ObservedTestSyscall.OPEN,
                ObservedTestSyscall.OPENAT,
                ObservedTestSyscall.OPENAT2,
                ObservedTestSyscall.CREAT,
                ObservedTestSyscall.PREAD64,
                ObservedTestSyscall.PREADV,
                ObservedTestSyscall.PREADV2,
                ObservedTestSyscall.FSYNC,
                ObservedTestSyscall.FDATASYNC,
                ObservedTestSyscall.STATX,
                ObservedTestSyscall.NEWFSTATAT,
                ObservedTestSyscall.UNLINK,
                ObservedTestSyscall.UNLINKAT,
                ObservedTestSyscall.FUTEX,
                ObservedTestSyscall.FUTEX_WAITV,
                ObservedTestSyscall.NANOSLEEP,
                ObservedTestSyscall.CLOCK_NANOSLEEP,
                ObservedTestSyscall.POLL,
                ObservedTestSyscall.PPOLL,
                ObservedTestSyscall.SELECT,
                ObservedTestSyscall.PSELECT6,
                ObservedTestSyscall.EPOLL_WAIT,
                ObservedTestSyscall.EPOLL_PWAIT,
                ObservedTestSyscall.EPOLL_PWAIT2,
                -> null
            } ?: return null
        return PayloadSample(raw, looksLikeTlsAppData(raw))
    }

    /**
     * Returns `true` if `timespecPtr` is NULL (infinite wait in `ppoll`/`pselect6`) or holds a non-zero
     * `struct timespec`. Returns `false` for zero timeouts or unreadable non-null pointers.
     */
    context(arena: NativeArena)
    fun readTimespecNonZero(
        tid: Tid,
        timespecPtr: Long,
    ): Boolean {
        if (timespecPtr == 0L) return true
        val bytes = memoryReader.readBytes(tid, timespecPtr, TIMESPEC_SIZE_BYTES)
        return if (bytes == null || bytes.size < TIMESPEC_SIZE_BYTES) {
            false
        } else {
            val bb = ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder())
            bb.getLong(0) != 0L || bb.getLong(Long.SIZE_BYTES) != 0L
        }
    }

    private fun pathOperandPointer(
        syscall: ObservedTestSyscall,
        args: LongArray,
    ): Long =
        when (syscall) {
            ObservedTestSyscall.OPEN,
            ObservedTestSyscall.CREAT,
            ObservedTestSyscall.UNLINK,
            -> args.getOrElse(0) { 0L }
            ObservedTestSyscall.OPENAT,
            ObservedTestSyscall.OPENAT2,
            ObservedTestSyscall.STATX,
            ObservedTestSyscall.NEWFSTATAT,
            ObservedTestSyscall.UNLINKAT,
            -> args.getOrElse(1) { 0L }
            ObservedTestSyscall.SOCKET,
            ObservedTestSyscall.CONNECT,
            ObservedTestSyscall.ACCEPT,
            ObservedTestSyscall.ACCEPT4,
            ObservedTestSyscall.SENDTO,
            ObservedTestSyscall.RECVFROM,
            ObservedTestSyscall.SENDMSG,
            ObservedTestSyscall.RECVMSG,
            ObservedTestSyscall.READ,
            ObservedTestSyscall.WRITE,
            ObservedTestSyscall.READV,
            ObservedTestSyscall.WRITEV,
            ObservedTestSyscall.PREAD64,
            ObservedTestSyscall.PWRITE64,
            ObservedTestSyscall.PREADV,
            ObservedTestSyscall.PWRITEV,
            ObservedTestSyscall.PREADV2,
            ObservedTestSyscall.PWRITEV2,
            ObservedTestSyscall.FSYNC,
            ObservedTestSyscall.FDATASYNC,
            ObservedTestSyscall.FUTEX,
            ObservedTestSyscall.FUTEX_WAITV,
            ObservedTestSyscall.NANOSLEEP,
            ObservedTestSyscall.CLOCK_NANOSLEEP,
            ObservedTestSyscall.POLL,
            ObservedTestSyscall.PPOLL,
            ObservedTestSyscall.SELECT,
            ObservedTestSyscall.PSELECT6,
            ObservedTestSyscall.EPOLL_WAIT,
            ObservedTestSyscall.EPOLL_PWAIT,
            ObservedTestSyscall.EPOLL_PWAIT2,
            -> 0L
        }

    context(arena: NativeArena)
    private fun socketTargetPointer(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
    ): Pair<Long, Int>? =
        when (syscall) {
            ObservedTestSyscall.CONNECT -> args.getOrElse(1) { 0L } to args.getOrElse(2) { 0L }.toInt()
            ObservedTestSyscall.SENDTO ->
                args.getOrElse(SENDTO_ADDR_ARG_INDEX) { 0L } to args.getOrElse(SENDTO_ADDRLEN_ARG_INDEX) { 0L }.toInt()
            ObservedTestSyscall.SENDMSG -> readSendmsgTargetPointer(tid, args.getOrElse(1) { 0L })
            ObservedTestSyscall.SOCKET,
            ObservedTestSyscall.ACCEPT,
            ObservedTestSyscall.ACCEPT4,
            ObservedTestSyscall.RECVFROM,
            ObservedTestSyscall.RECVMSG,
            ObservedTestSyscall.READ,
            ObservedTestSyscall.WRITE,
            ObservedTestSyscall.READV,
            ObservedTestSyscall.WRITEV,
            ObservedTestSyscall.OPEN,
            ObservedTestSyscall.OPENAT,
            ObservedTestSyscall.OPENAT2,
            ObservedTestSyscall.CREAT,
            ObservedTestSyscall.PREAD64,
            ObservedTestSyscall.PWRITE64,
            ObservedTestSyscall.PREADV,
            ObservedTestSyscall.PWRITEV,
            ObservedTestSyscall.PREADV2,
            ObservedTestSyscall.PWRITEV2,
            ObservedTestSyscall.FSYNC,
            ObservedTestSyscall.FDATASYNC,
            ObservedTestSyscall.STATX,
            ObservedTestSyscall.NEWFSTATAT,
            ObservedTestSyscall.UNLINK,
            ObservedTestSyscall.UNLINKAT,
            ObservedTestSyscall.FUTEX,
            ObservedTestSyscall.FUTEX_WAITV,
            ObservedTestSyscall.NANOSLEEP,
            ObservedTestSyscall.CLOCK_NANOSLEEP,
            ObservedTestSyscall.POLL,
            ObservedTestSyscall.PPOLL,
            ObservedTestSyscall.SELECT,
            ObservedTestSyscall.PSELECT6,
            ObservedTestSyscall.EPOLL_WAIT,
            ObservedTestSyscall.EPOLL_PWAIT,
            ObservedTestSyscall.EPOLL_PWAIT2,
            -> null
        }

    context(arena: NativeArena)
    private fun readSendmsgTargetPointer(
        tid: Tid,
        msghdrPtr: Long,
    ): Pair<Long, Int>? {
        if (msghdrPtr == 0L) return null
        val hdr = readMsghdrBytes(tid, msghdrPtr) ?: return null
        val namePtr = hdr.getLong(Layouts.MSGHDR_NAME_OFFSET.toInt())
        val nameLen = hdr.getInt(Layouts.MSGHDR_NAMELEN_OFFSET.toInt())
        return if (namePtr == 0L || nameLen <= 0) null else namePtr to nameLen
    }

    context(arena: NativeArena)
    private fun readSendmsgPayload(
        tid: Tid,
        msghdrPtr: Long,
        maxBytes: Int,
    ): ByteArray? {
        if (msghdrPtr == 0L) return null
        val hdr = readMsghdrBytes(tid, msghdrPtr) ?: return null
        val iovPtr = hdr.getLong(Layouts.MSGHDR_IOV_OFFSET.toInt())
        val iovLen = hdr.getLong(Layouts.MSGHDR_IOVLEN_OFFSET.toInt())
        return readIovecArray(tid, iovPtr, iovLen, maxBytes)
    }

    context(arena: NativeArena)
    private fun readMsghdrBytes(
        tid: Tid,
        msghdrPtr: Long,
    ): ByteBuffer? {
        val size = ProfilerFfiLayouts.MSGHDR_SIZE.toInt()
        val bytes = memoryReader.readBytes(tid, msghdrPtr, size) ?: return null
        if (bytes.size < size) return null
        return ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder())
    }

    context(arena: NativeArena)
    private fun readFlatBuffer(
        tid: Tid,
        bufPtr: Long,
        count: Long,
        maxBytes: Int,
    ): ByteArray? {
        if (bufPtr == 0L || count <= 0L) return null
        val toRead = count.coerceAtMost(maxBytes.toLong()).toInt()
        return memoryReader.readBytes(tid, bufPtr, toRead)
    }

    context(arena: NativeArena)
    private fun readIovecArray(
        tid: Tid,
        iovPtr: Long,
        iovCnt: Long,
        maxBytes: Int,
    ): ByteArray? {
        if (iovPtr == 0L || iovCnt <= 0L) return null
        val segments = iovCnt.coerceAtMost(MAX_IOV_SEGMENTS.toLong()).toInt()
        val stride = ProfilerFfiLayouts.IOVEC_SIZE.toInt()
        val tableBytes = memoryReader.readBytes(tid, iovPtr, segments * stride) ?: return null
        val table = ByteBuffer.wrap(tableBytes).order(ByteOrder.nativeOrder())
        val out = ByteArray(maxBytes)
        var written = 0
        var idx = 0
        while (idx < segments && written < maxBytes && (idx + 1) * stride <= tableBytes.size) {
            val baseOffset = idx * stride
            val segPtr = table.getLong(baseOffset + Layouts.IOVEC_BASE_OFFSET.toInt())
            val segLen = table.getLong(baseOffset + Layouts.IOVEC_LEN_OFFSET.toInt())
            written += copySegment(tid, segPtr, segLen, out, written, maxBytes - written)
            idx++
        }
        return if (written == 0) null else out.copyOf(written)
    }

    context(arena: NativeArena)
    private fun copySegment(
        tid: Tid,
        segPtr: Long,
        segLen: Long,
        dest: ByteArray,
        offset: Int,
        remaining: Int,
    ): Int {
        if (segPtr == 0L || segLen <= 0L || remaining <= 0) return 0
        val toRead = segLen.coerceAtMost(remaining.toLong()).toInt()
        val chunk = memoryReader.readBytes(tid, segPtr, toRead) ?: return 0
        val copied = chunk.size.coerceAtMost(remaining)
        System.arraycopy(chunk, 0, dest, offset, copied)
        return copied
    }

    context(arena: NativeArena)
    fun readPollFds(
        tid: Tid,
        pollFdsPtr: Long,
        nfds: Long,
        maxFds: Int = MAX_POLL_FDS_INSPECTED,
    ): IntArray? {
        if (pollFdsPtr == 0L || nfds <= 0L) return null
        val bounded = nfds.coerceAtMost(maxFds.toLong()).toInt()
        val stride = Layouts.POLLFD_SIZE.toInt()
        val bytes = memoryReader.readBytes(tid, pollFdsPtr, bounded * stride) ?: return null
        val bb = ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder())
        val out = ArrayList<Int>(bounded)
        var idx = 0
        while ((idx + 1) * stride <= bytes.size) {
            val fd = bb.getInt(idx * stride + Layouts.POLLFD_FD_OFFSET.toInt())
            if (fd >= 0) out += fd
            idx++
        }
        return out.toIntArray()
    }

    context(arena: NativeArena)
    fun readSelectFds(
        tid: Tid,
        nfds: Long,
        readFdsPtr: Long,
        writeFdsPtr: Long,
        exceptFdsPtr: Long,
    ): IntArray? {
        val boundedNfds = nfds.coerceIn(0L, MAX_SELECT_NFDS.toLong()).toInt()
        if (boundedNfds <= 0) return null
        val byteCount = ((boundedNfds + BITS_PER_BYTE - 1) / BITS_PER_BYTE).coerceAtLeast(1)
        val found = LinkedHashSet<Int>()
        for (ptr in longArrayOf(readFdsPtr, writeFdsPtr, exceptFdsPtr)) {
            if (ptr == 0L) continue
            val bytes = memoryReader.readBytes(tid, ptr, byteCount) ?: return null
            collectSetBitFds(bytes, boundedNfds, found)
        }
        return found.toIntArray()
    }

    private fun collectSetBitFds(
        bytes: ByteArray,
        nfds: Int,
        out: MutableSet<Int>,
    ) {
        val limit = nfds.coerceAtMost(bytes.size * BITS_PER_BYTE)
        for (fd in 0 until limit) {
            val byteIdx = fd / BITS_PER_BYTE
            val bitMask = 1 shl (fd % BITS_PER_BYTE)
            if ((bytes[byteIdx].toInt() and bitMask) != 0) {
                out += fd
            }
        }
    }

    context(arena: NativeArena)
    fun hasPathWriteIntent(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
        arch: Arch = Arch.current(),
    ): Boolean = evaluatePathWriteIntent(tid, syscall, args, arch, failClosed = false)

    /**
     * Fail-closed write-intent check for boundary/purity evaluators: treats unknown flag bits,
     * [OpenAccessMode.UNKNOWN], and unreadable or extended `openat2(2)` `open_how` structs as write-like.
     */
    context(arena: NativeArena)
    internal fun hasFailClosedPathWriteIntent(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
        arch: Arch = Arch.current(),
    ): Boolean = evaluatePathWriteIntent(tid, syscall, args, arch, failClosed = true)

    context(arena: NativeArena)
    private fun evaluatePathWriteIntent(
        tid: Tid,
        syscall: ObservedTestSyscall,
        args: LongArray,
        arch: Arch,
        failClosed: Boolean,
    ): Boolean =
        when (syscall) {
            ObservedTestSyscall.CREAT,
            ObservedTestSyscall.UNLINK,
            ObservedTestSyscall.UNLINKAT,
            -> true
            ObservedTestSyscall.OPEN -> isWriteFlags(args.getOrElse(1) { 0L }, arch, failClosed)
            ObservedTestSyscall.OPENAT -> isWriteFlags(args.getOrElse(2) { 0L }, arch, failClosed)
            ObservedTestSyscall.OPENAT2 -> {
                val flags = readOpenAt2Flags(tid, args)
                if (flags == null) failClosed else isWriteFlags(flags, arch, failClosed)
            }
            ObservedTestSyscall.STATX,
            ObservedTestSyscall.NEWFSTATAT,
            ObservedTestSyscall.SOCKET,
            ObservedTestSyscall.CONNECT,
            ObservedTestSyscall.ACCEPT,
            ObservedTestSyscall.ACCEPT4,
            ObservedTestSyscall.SENDTO,
            ObservedTestSyscall.RECVFROM,
            ObservedTestSyscall.SENDMSG,
            ObservedTestSyscall.RECVMSG,
            ObservedTestSyscall.READ,
            ObservedTestSyscall.WRITE,
            ObservedTestSyscall.READV,
            ObservedTestSyscall.WRITEV,
            ObservedTestSyscall.PREAD64,
            ObservedTestSyscall.PWRITE64,
            ObservedTestSyscall.PREADV,
            ObservedTestSyscall.PWRITEV,
            ObservedTestSyscall.PREADV2,
            ObservedTestSyscall.PWRITEV2,
            ObservedTestSyscall.FSYNC,
            ObservedTestSyscall.FDATASYNC,
            ObservedTestSyscall.FUTEX,
            ObservedTestSyscall.FUTEX_WAITV,
            ObservedTestSyscall.NANOSLEEP,
            ObservedTestSyscall.CLOCK_NANOSLEEP,
            ObservedTestSyscall.POLL,
            ObservedTestSyscall.PPOLL,
            ObservedTestSyscall.SELECT,
            ObservedTestSyscall.PSELECT6,
            ObservedTestSyscall.EPOLL_WAIT,
            ObservedTestSyscall.EPOLL_PWAIT,
            ObservedTestSyscall.EPOLL_PWAIT2,
            -> false
        }

    private fun isWriteFlags(
        flags: Long,
        arch: Arch,
        failClosed: Boolean,
    ): Boolean {
        val decoded = DecodedOpenFlags.decode(flags, arch)
        val explicitWrite = decoded.isWrite || OpenFlagBit.APPEND in decoded.flags
        val unknownWrite = failClosed && (decoded.hasUnknownBits || decoded.accessMode == OpenAccessMode.UNKNOWN)
        return explicitWrite || unknownWrite
    }

    context(arena: NativeArena)
    private fun readOpenAt2Flags(
        tid: Tid,
        args: LongArray,
    ): Long? {
        val howPtr = args.getOrElse(OPENAT2_HOW_ARG_INDEX) { 0L }
        val howSize = args.getOrElse(OPENAT2_SIZE_ARG_INDEX) { 0L }
        val bytes =
            if (howPtr != 0L && howSize in OpenHowFlagDecoder.OPEN_HOW_MIN_SIZE..OpenHowFlagDecoder.PAGE_SIZE) {
                memoryReader.readBytes(tid, howPtr, howSize.toInt())
            } else {
                null
            }
        return bytes?.let { OpenHowFlagDecoder.decodeOpenHowFlags(it, howSize) }
    }

    internal companion object {
        const val DEFAULT_MAX_PAYLOAD_BYTES = 512
        const val MAX_POLL_FDS_INSPECTED = 64
        private const val MAX_SELECT_NFDS = 1024
        private const val BITS_PER_BYTE = 8
        private const val OPENAT2_HOW_ARG_INDEX = 2
        private const val OPENAT2_SIZE_ARG_INDEX = 3
        private const val HARD_MAX_PAYLOAD_BYTES = 4096
        private const val MAX_IOV_SEGMENTS = 8
        private const val MIN_SOCKADDR_LEN = 2
        private const val TIMESPEC_SIZE_BYTES = 16
        private const val SENDTO_ADDR_ARG_INDEX = 4
        private const val SENDTO_ADDRLEN_ARG_INDEX = 5
        private const val BYTE_MASK = 0xFF
        private const val TLS_CONTENT_TYPE_APP_DATA: Byte = 0x17
        private const val TLS_MAJOR_VERSION: Byte = 0x03
        private const val TLS_MINOR_MAX: Int = 0x04
        private const val TLS_HEADER_BYTES = 5

        fun looksLikeTlsAppData(bytes: ByteArray): Boolean =
            bytes.size >= TLS_HEADER_BYTES &&
                bytes[0] == TLS_CONTENT_TYPE_APP_DATA &&
                bytes[1] == TLS_MAJOR_VERSION &&
                (bytes[2].toInt() and BYTE_MASK) in 0..TLS_MINOR_MAX
    }
}
