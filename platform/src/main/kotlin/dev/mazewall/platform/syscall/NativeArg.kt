package dev.mazewall.platform.syscall

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.lifecycle.CloneFlags
import dev.mazewall.platform.lifecycle.MemoryAddress
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Uid

/**
 * A sealed interface representing valid argument types that can be passed to native system calls.
 * This ensures that parameters are validated at compile-time, replacing the error-prone 'Any?' type.
 */
@dev.mazewall.platform.lifecycle.MazewallInternal
public sealed interface NativeArg {
    /**
     * Converts this argument to a native [Long] representation suitable for FFM downcalls.
     */
    public val asLong: Long

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class LongArg(
        public val value: Long,
    ) : NativeArg {
        override val asLong: Long get() = value
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class IntArg(
        public val value: Int,
    ) : NativeArg {
        override val asLong: Long get() = value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class MemoryArg(
        public val value: ManagedSegment,
    ) : NativeArg {
        override val asLong: Long get() = value.address()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class FdArg(
        public val fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    ) : NativeArg {
        override val asLong: Long
            get() {
                check(fd.isLiveForIo()) {
                    "refusing kernel downcall for retired FileDescriptor fd=${fd.value}"
                }
                return fd.value.toLong()
            }
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class PidArg(
        public val pid: Pid,
    ) : NativeArg {
        override val asLong: Long get() = pid.value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class UidArg(
        public val uid: Uid,
    ) : NativeArg {
        override val asLong: Long get() = uid.value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class AddrArg(
        public val addr: MemoryAddress,
    ) : NativeArg {
        override val asLong: Long get() = addr.value
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class OpenFlagsArg(
        public val flags: OpenFlags,
    ) : NativeArg {
        override val asLong: Long get() = flags.value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class MmapProtArg(
        public val prot: MmapProt,
    ) : NativeArg {
        override val asLong: Long get() = prot.value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class MmapFlagsArg(
        public val flags: MmapFlags,
    ) : NativeArg {
        override val asLong: Long get() = flags.value.toLong()
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    @JvmInline
    public value class CloneFlagsArg(
        public val flags: CloneFlags,
    ) : NativeArg {
        override val asLong: Long get() = flags.value
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    public data object NullArg : NativeArg {
        override val asLong: Long get() = 0L
    }
}

@dev.mazewall.platform.lifecycle.MazewallInternal
public fun NativeArg.ebadfUnlessLive(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? = if (this is NativeArg.FdArg) fd.ebadfUnlessLive() else null

@dev.mazewall.platform.lifecycle.MazewallInternal
public fun ebadfUnlessLive(vararg args: NativeArg): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? {
    for (arg in args) {
        val denied = arg.ebadfUnlessLive()
        if (denied != null) {
            return denied
        }
    }
    return null
}
