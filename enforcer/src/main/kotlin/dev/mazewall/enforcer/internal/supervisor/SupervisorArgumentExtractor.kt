package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Decodes syscall arguments after the handler has supplied bounded tracee-memory reads. */
internal object SupervisorArgumentExtractor {
    fun extract(
        nr: Int,
        tid: Tid,
        args: LongArray,
        arch: Arch,
        readString: (Tid, Long) -> String?,
        readBytes: (Tid, Long, Int) -> ByteArray?,
    ): SyscallArguments {
        var path: String? = null
        var sockaddr: ByteArray? = null
        var dirfd = TraceeDirFd.CurrentWorkingDirectory
        var openHow: OpenHowDecode = OpenHowDecode.Absent
        when (nr) {
            arch[Syscall.OPEN] -> path = readString(tid, args[0])
            arch[Syscall.OPENAT] -> {
                dirfd = TraceeDirFd(args[0].toInt())
                path = readString(tid, args[1])
            }
            arch[Syscall.OPENAT2] -> {
                dirfd = TraceeDirFd(args[0].toInt())
                path = readString(tid, args[1])
                openHow = decodeOpenHow(if (args.size > OPENAT2_SIZE_ARG_INDEX) args[OPENAT2_SIZE_ARG_INDEX] else 0L) { length -> readBytes(tid, args[2], length) }
            }
            arch[Syscall.CONNECT] -> args[2].toInt().takeIf { it in 1..MAX_ADDRESS_LENGTH }?.let { sockaddr = readBytes(tid, args[1], it) }
            arch[Syscall.ACCEPT], arch[Syscall.ACCEPT4] -> dirfd = TraceeDirFd(args[0].toInt())
            arch[Syscall.EXECVE] -> path = readString(tid, args[0])
            arch[Syscall.EXECVEAT] -> {
                dirfd = TraceeDirFd(args[0].toInt())
                path = readString(tid, args[1])
            }
        }
        return SyscallArguments(path, sockaddr, dirfd, openHow)
    }

    // Linux openat2 rejects usize < 24 and usize > PAGE_SIZE before open, and rejects a nonzero extension tail.
    // VALID_OPEN_FLAGS has no bits above 31, so a high flag bit is EINVAL rather than a narrowed open.
    private fun decodeOpenHow(
        size: Long,
        readBytes: (Int) -> ByteArray?,
    ): OpenHowDecode = openHowSizeErrno(size)?.let(OpenHowDecode::Rejected) ?: decodeCompleteOpenHow(readBytes(size.toInt()))

    private fun openHowSizeErrno(size: Long): Int? =
        when {
            size < 0 || size > PAGE_SIZE -> NativeConstants.E2BIG
            size < Layouts.OPEN_HOW_SIZE -> NativeConstants.EINVAL
            else -> null
        }

    private fun decodeCompleteOpenHow(bytes: ByteArray?): OpenHowDecode {
        val body = bytes?.takeIf { it.size >= Layouts.OPEN_HOW_SIZE }
        val tailRejected = body?.drop(Layouts.OPEN_HOW_SIZE.toInt())?.any { it != 0.toByte() } == true
        val buffer = if (body != null && !tailRejected) ByteBuffer.wrap(body).order(ByteOrder.nativeOrder()) else null
        val flags = buffer?.getLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt()) ?: 0L
        val how =
            buffer?.let {
                OpenHow(
                    OpenFlags(flags.toInt()),
                    it.getLong(Layouts.OPEN_HOW_MODE_OFFSET.toInt()),
                    it.getLong(Layouts.OPEN_HOW_RESOLVE_OFFSET.toInt()),
                )
            }
        return when {
            tailRejected -> OpenHowDecode.Rejected(NativeConstants.E2BIG)
            flags ushr FLAG_HIGH_SHIFT != 0L -> OpenHowDecode.Rejected(NativeConstants.EINVAL)
            how != null -> OpenHowDecode.Parsed(how)
            else -> OpenHowDecode.Absent
        }
    }

    private const val MAX_ADDRESS_LENGTH = 128
    private const val OPENAT2_SIZE_ARG_INDEX = 3
    private const val PAGE_SIZE = 4096L
    private const val FLAG_HIGH_SHIFT = 32
}
