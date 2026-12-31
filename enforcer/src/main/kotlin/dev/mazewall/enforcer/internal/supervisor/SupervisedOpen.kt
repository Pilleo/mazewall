package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.seccomp.SupervisedSyscall
import dev.mazewall.platform.syscall.Arch

/** A directory-fd number owned by the tracee, never by the supervisor process. */
@JvmInline
internal value class TraceeDirFd(
    val value: Int,
) {
    companion object {
        val CurrentWorkingDirectory = TraceeDirFd(-100)
    }
}

/**
 * Typed open/openat/openat2 so [args][2] cannot be used as flags for openat2.
 * [OpenAt2] carries [OpenHow]; do not emulate it with `open`/`openat`.
 */
internal sealed interface SupervisedOpen {
    val path: String
    val mode: Int

    data class Open(
        override val path: String,
        val flags: OpenFlags,
        override val mode: Int = 0,
    ) : SupervisedOpen

    data class OpenAt(
        val dirfd: TraceeDirFd,
        override val path: String,
        val flags: OpenFlags,
        override val mode: Int = 0,
    ) : SupervisedOpen

    data class OpenAt2(
        val dirfd: TraceeDirFd,
        override val path: String,
        val how: OpenHow,
    ) : SupervisedOpen {
        override val mode: Int get() = how.mode.toInt()
    }

    companion object {
        private const val OPEN_MIN_ARGS = 2
        private const val OPEN_FLAGS_INDEX = 1
        private const val OPEN_MODE_INDEX = 2
        private const val OPENAT_MIN_ARGS = 3
        private const val OPENAT_FLAGS_INDEX = 2
        private const val OPENAT_MODE_INDEX = 3

        fun parse(
            nr: Int,
            args: LongArray,
            path: String,
            arch: Arch,
            how: OpenHow? = null,
        ): SupervisedOpen? =
            when (SupervisedSyscall.parse(arch, SyscallNumber(nr))) {
                is SupervisedSyscall.Open.Plain -> parseOpen(args, path)
                is SupervisedSyscall.Open.At -> parseOpenAt(args, path)
                is SupervisedSyscall.Open.At2 -> parseOpenAt2(args, path, how)
                is SupervisedSyscall.Connect,
                is SupervisedSyscall.Accept,
                is SupervisedSyscall.Exec,
                is SupervisedSyscall.Spawn,
                is SupervisedSyscall.Unknown,
                -> null
            }

        private fun parseOpen(
            args: LongArray,
            path: String,
        ): Open? =
            if (args.size < OPEN_MIN_ARGS) {
                null
            } else {
                val flags = OpenFlags(args[OPEN_FLAGS_INDEX].toInt())
                val mode = if (args.size > OPEN_MODE_INDEX) args[OPEN_MODE_INDEX].toInt() else 0
                Open(path, flags, mode)
            }

        private fun parseOpenAt(
            args: LongArray,
            path: String,
        ): OpenAt? =
            if (args.size < OPENAT_MIN_ARGS) {
                null
            } else {
                val flags = OpenFlags(args[OPENAT_FLAGS_INDEX].toInt())
                val mode = if (args.size > OPENAT_MODE_INDEX) args[OPENAT_MODE_INDEX].toInt() else 0
                OpenAt(TraceeDirFd(args[0].toInt()), path, flags, mode)
            }

        private fun parseOpenAt2(
            args: LongArray,
            path: String,
            how: OpenHow?,
        ): OpenAt2? =
            if (args.isEmpty() || how == null) {
                null
            } else {
                OpenAt2(TraceeDirFd(args[0].toInt()), path, how)
            }
    }
}

/** Linux `struct open_how` (flags, mode, resolve). */
internal data class OpenHow(
    val flags: OpenFlags,
    val mode: Long,
    val resolve: Long,
)
