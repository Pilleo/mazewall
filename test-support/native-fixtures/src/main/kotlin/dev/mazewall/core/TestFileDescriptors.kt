package dev.mazewall.platform.lifecycle

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.syscall.*

/** Test-only native acquisition simulation. Never shipped in the production platform artifact. */
object TestFileDescriptors {
    fun <R : FileDescriptorRole> adopt(
        value: Int,
        role: R,
        arena: NativeArena? = null,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> = FileDescriptor.acquiredSynthetic(value, role, arena)

    inline fun <reified R : FileDescriptorRole> replace(
        value: Int,
        arena: NativeArena? = null,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> = adopt(value, roleFor(R::class.java), arena)

    fun <R : FileDescriptorRole> roleFor(roleClass: Class<R>): R =
        roleClass.cast(
            when (roleClass) {
                FileDescriptorRole.Generic::class.java -> FileDescriptorRole.Generic
                FileDescriptorRole.Ruleset::class.java -> FileDescriptorRole.Ruleset
                FileDescriptorRole.OPath::class.java -> FileDescriptorRole.OPath
                FileDescriptorRole.SeccompNotif::class.java -> FileDescriptorRole.SeccompNotif
                FileDescriptorRole.UnixSocket::class.java -> FileDescriptorRole.UnixSocket
                FileDescriptorRole.Pid::class.java -> FileDescriptorRole.Pid
                else -> FileDescriptorRole.Generic
            },
        )
}

fun LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>.testAcquisition(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
    when (this) {
        is LinuxNative.SyscallResult.Success -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(value).recordDescriptorAcquisition(synthetic = true)
        is LinuxNative.SyscallResult.Error -> this
    }

fun LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>.testSyscallAcquisition(
    nr: Long,
    a1: NativeArg,
    a2: NativeArg,
    a3: NativeArg,
): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
    val arch = Arch.current()
    val acquired = nr == arch[Syscall.OPEN].toLong() ||
        nr == arch[Syscall.OPENAT].toLong() ||
        nr == arch[Syscall.OPENAT2].toLong() ||
        nr == arch[Syscall.SOCKET].toLong() ||
        nr == arch[Syscall.MEMFD_CREATE].toLong() ||
        nr == arch[Syscall.PIDFD_OPEN].toLong() ||
        nr == arch[Syscall.PIDFD_GETFD].toLong() ||
        (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR && a3.asLong == 0L) ||
        (
            nr == arch.seccompSyscallNumber.toLong() &&
            a1.asLong == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
            a2.asLong and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER != 0L
        )
    return if (acquired) testAcquisition() else this
}
