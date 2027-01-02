package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.DecodedOpenFlags
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.OpenAccessMode
import dev.mazewall.ffi.OpenFlagBit
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.kernelhound.ffi.TestingFfiLayouts
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.platform.socket.OpenHowFlagDecoder
import dev.mazewall.platform.socket.SockaddrDecoder
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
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
        syscall: Syscall,
        args: LongArray,
    ): String? = readStringAtPointer(tid, pathOperandPointer(syscall, args))

    context(arena: NativeArena)
    fun readSecondaryPathOperand(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): String? = readStringAtPointer(tid, secondaryPathOperandPointer(syscall, args))

    context(arena: NativeArena)
    private fun readStringAtPointer(
        tid: Tid,
        ptr: Long,
    ): String? {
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
        syscall: Syscall,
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
    fun readSockaddrFamily(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): Int {
        val target = socketTargetPointer(tid, syscall, args)
        val bytes =
            target
                ?.takeIf { (ptr, len) -> ptr != 0L && len >= MIN_SOCKADDR_LEN }
                ?.let { (ptr, _) -> memoryReader.readBytes(tid, ptr, MIN_SOCKADDR_LEN) }
                ?.takeIf { it.size >= MIN_SOCKADDR_LEN }
        return bytes
            ?.let {
                ByteBuffer
                    .wrap(it)
                    .order(ByteOrder.nativeOrder())
                    .short
                    .toInt() and SOCKADDR_FAMILY_MASK
            } ?: -1
    }

    context(arena: NativeArena)
    fun readWritePayload(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        maxBytes: Int = DEFAULT_MAX_PAYLOAD_BYTES,
    ): PayloadSample? {
        val limit = maxBytes.coerceIn(1, HARD_MAX_PAYLOAD_BYTES)
        val raw =
            when (syscall) {
                Syscall.WRITE,
                Syscall.SENDTO,
                Syscall.PWRITE64,
                -> readFlatBuffer(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L }, limit)
                Syscall.WRITEV,
                Syscall.PWRITEV,
                Syscall.PWRITEV2,
                -> readIovecArray(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L }, limit)
                Syscall.SENDMSG -> readSendmsgPayload(tid, args.getOrElse(1) { 0L }, limit)
                Syscall.SENDMMSG -> readSendmmsgPayload(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L }, limit)
                else -> null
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
        syscall: Syscall,
        args: LongArray,
    ): Long =
        when (syscall) {
            Syscall.OPEN,
            Syscall.CREAT,
            Syscall.ACCESS,
            Syscall.UNLINK,
            Syscall.RENAME,
            Syscall.MKDIR,
            Syscall.RMDIR,
            Syscall.TRUNCATE,
            Syscall.EXECVE,
            Syscall.CHMOD,
            Syscall.CHOWN,
            Syscall.LCHOWN,
            Syscall.LINK,
            -> args.getOrElse(0) { 0L }
            Syscall.OPENAT,
            Syscall.OPENAT2,
            Syscall.FACCESSAT,
            Syscall.FACCESSAT2,
            Syscall.STATX,
            Syscall.FSTATAT,
            Syscall.UNLINKAT,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.MKDIRAT,
            Syscall.EXECVEAT,
            Syscall.FCHMODAT,
            Syscall.FCHMODAT2,
            Syscall.FCHOWNAT,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            -> args.getOrElse(1) { 0L }
            Syscall.SYMLINKAT -> args.getOrElse(SYMLINKAT_LINKPATH_ARG_INDEX) { 0L }
            else -> 0L
        }

    private fun secondaryPathOperandPointer(
        syscall: Syscall,
        args: LongArray,
    ): Long =
        when (syscall) {
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            -> args.getOrElse(0) { 0L }
            Syscall.RENAME,
            Syscall.LINK,
            -> args.getOrElse(1) { 0L }
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.LINKAT,
            -> args.getOrElse(RENAMEAT_NEWPATH_ARG_INDEX) { 0L }
            else -> 0L
        }

    context(arena: NativeArena)
    private fun socketTargetPointer(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): Pair<Long, Int>? =
        when (syscall) {
            Syscall.CONNECT,
            Syscall.BIND,
            -> args.getOrElse(1) { 0L } to args.getOrElse(2) { 0L }.toInt()
            Syscall.SENDTO ->
                args.getOrElse(SENDTO_ADDR_ARG_INDEX) { 0L } to args.getOrElse(SENDTO_ADDRLEN_ARG_INDEX) { 0L }.toInt()
            Syscall.SENDMSG -> readSendmsgTargetPointer(tid, args.getOrElse(1) { 0L })
            Syscall.SENDMMSG -> readSendmmsgTargetPointer(tid, args.getOrElse(1) { 0L }, args.getOrElse(2) { 0L })
            else -> null
        }

    context(arena: NativeArena)
    private fun readSendmmsgTargetPointer(
        tid: Tid,
        msgvecPtr: Long,
        rawVlen: Long,
    ): Pair<Long, Int>? {
        val vlen = rawVlen.toInt()
        if (msgvecPtr == 0L || vlen <= 0 || vlen > MAX_SENDMMSG_BATCH) return null
        val stride = MMSGHDR_STRIDE
        var first: Pair<Long, Int>? = null
        for (idx in 0 until vlen) {
            val hdrPtr = msgvecPtr + idx * stride
            val target = readSendmsgTargetPointer(tid, hdrPtr)
            if (target != null && first == null) {
                first = target
            }
        }
        return first
    }

    context(arena: NativeArena)
    private fun readSendmmsgPayload(
        tid: Tid,
        msgvecPtr: Long,
        rawVlen: Long,
        maxBytes: Int,
    ): ByteArray? {
        val vlen = rawVlen.toInt()
        if (msgvecPtr == 0L || vlen <= 0 || vlen > MAX_SENDMMSG_BATCH) return null
        val stride = MMSGHDR_STRIDE
        val out = ByteArray(maxBytes)
        var written = 0
        for (idx in 0 until vlen) {
            val hdrPtr = msgvecPtr + idx * stride
            val hdr = readMsghdrBytes(tid, hdrPtr) ?: return null
            if (written < maxBytes) {
                val iovPtr = hdr.getLong(Layouts.MSGHDR_IOV_OFFSET.toInt())
                val iovLen = hdr.getLong(Layouts.MSGHDR_IOVLEN_OFFSET.toInt())
                val chunk = readIovecArray(tid, iovPtr, iovLen, maxBytes - written)
                if (chunk != null) {
                    val copied = chunk.size.coerceAtMost(maxBytes - written)
                    System.arraycopy(chunk, 0, out, written, copied)
                    written += copied
                }
            }
        }
        return if (written == 0) null else out.copyOf(written)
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
        val size = TestingFfiLayouts.MSGHDR_SIZE.toInt()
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
        val stride = TestingFfiLayouts.IOVEC_SIZE.toInt()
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
        syscall: Syscall,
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
        syscall: Syscall,
        args: LongArray,
        arch: Arch = Arch.current(),
    ): Boolean = evaluatePathWriteIntent(tid, syscall, args, arch, failClosed = true)

    /** Reads raw `open(2)`/`openat(2)`/`openat2(2)` flags; returns `null` if unavailable or unreadable. */
    context(arena: NativeArena)
    internal fun readOpenFlags(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): Long? =
        when (syscall) {
            Syscall.OPEN -> args.getOrNull(1)
            Syscall.OPENAT -> args.getOrNull(2)
            Syscall.OPENAT2 -> readOpenAt2Flags(tid, args)
            else -> null
        }

    context(arena: NativeArena)
    private fun evaluatePathWriteIntent(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
        arch: Arch,
        failClosed: Boolean,
    ): Boolean =
        when (syscall) {
            Syscall.CREAT,
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.TRUNCATE,
            Syscall.CHMOD,
            Syscall.FCHMODAT,
            Syscall.FCHMODAT2,
            Syscall.CHOWN,
            Syscall.LCHOWN,
            Syscall.FCHOWNAT,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            -> true
            Syscall.OPEN -> isWriteFlags(args.getOrElse(1) { 0L }, arch, failClosed)
            Syscall.OPENAT -> isWriteFlags(args.getOrElse(2) { 0L }, arch, failClosed)
            Syscall.OPENAT2 -> {
                val flags = readOpenAt2Flags(tid, args)
                if (flags == null) failClosed else isWriteFlags(flags, arch, failClosed)
            }
            else -> false
        }

    private fun isWriteFlags(
        flags: Long,
        arch: Arch,
        failClosed: Boolean,
    ): Boolean = isWriteOpenFlags(flags, arch, failClosed)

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
        private const val SYMLINKAT_LINKPATH_ARG_INDEX = 2
        private const val RENAMEAT_NEWPATH_ARG_INDEX = 3
        private const val SOCKADDR_FAMILY_MASK = 0xFFFF
        private const val HARD_MAX_PAYLOAD_BYTES = 4096
        private const val MAX_IOV_SEGMENTS = 64
        private const val MAX_SENDMMSG_BATCH = 64
        private val MMSGHDR_STRIDE: Long = (TestingFfiLayouts.MSGHDR_SIZE + Int.SIZE_BYTES + 7L) and 7L.inv()
        private const val MIN_SOCKADDR_LEN = 2
        private const val TIMESPEC_SIZE_BYTES = 16
        private const val SENDTO_ADDR_ARG_INDEX = 4
        private const val SENDTO_ADDRLEN_ARG_INDEX = 5
        private const val BYTE_MASK = 0xFF
        private const val TLS_CONTENT_TYPE_APP_DATA: Byte = 0x17
        private const val TLS_MAJOR_VERSION: Byte = 0x03
        private const val TLS_MINOR_MAX: Int = 0x04
        private const val TLS_HEADER_BYTES = 5

        internal fun isWriteOpenFlags(
            flags: Long,
            arch: Arch = Arch.current(),
            failClosed: Boolean = true,
        ): Boolean {
            val decoded = DecodedOpenFlags.decode(flags, arch)
            val explicitWrite = decoded.isWrite || OpenFlagBit.APPEND in decoded.flags
            val unknownWrite = failClosed && (decoded.hasUnknownBits || decoded.accessMode == OpenAccessMode.UNKNOWN)
            return explicitWrite || unknownWrite
        }

        fun looksLikeTlsAppData(bytes: ByteArray): Boolean =
            bytes.size >= TLS_HEADER_BYTES &&
                bytes[0] == TLS_CONTENT_TYPE_APP_DATA &&
                bytes[1] == TLS_MAJOR_VERSION &&
                (bytes[2].toInt() and BYTE_MASK) in 0..TLS_MINOR_MAX
    }
}
