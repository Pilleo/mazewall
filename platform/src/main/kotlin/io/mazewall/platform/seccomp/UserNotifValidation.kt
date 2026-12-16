package io.mazewall.platform.seccomp

import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.IoctlPayload
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.typed
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg

private const val DEFAULT_NOTIF_IOCTL_ATTEMPTS = 8
private const val MIN_NON_STDIO_FD = 3L

/**
 * Shared seccomp USER_NOTIF listener installation and TOCTOU notification validation.
 */
@MazewallInternal
internal object UserNotifValidation {
    public fun isNotificationValid(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        id: Long,
        arena: NativeArena,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): Boolean {
        require(maxAttempts > 0) { "maxAttempts must be positive" }
        val idSegment = arena.allocate(Long.SIZE_BYTES.toLong(), Long.SIZE_BYTES.toLong())
        idSegment.writeLong(0L, id)
        repeat(maxAttempts) {
            val result =
                raw.ioctl(
                    listenerFd,
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID,
                    idSegment.typed<IoctlPayload.SeccompNotifId>(),
                )
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) {
                return@repeat
            }
            return result is LinuxNative.SyscallResult.Success
        }
        return false
    }

    public fun installUserNotifFilter(
        engine: NativeEngine,
        arch: Arch,
        sockFprog: io.mazewall.ffi.memory.ManagedSegment,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val rawListener = installListenerWithEintrRetry(engine, arch, sockFprog, maxAttempts)
        return normalizeListenerDescriptor(engine, rawListener)
    }

    private fun installListenerWithEintrRetry(
        engine: NativeEngine,
        arch: Arch,
        sockFprog: io.mazewall.ffi.memory.ManagedSegment,
        maxAttempts: Int,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        require(maxAttempts > 0) { "maxAttempts must be positive" }
        repeat(maxAttempts) {
            val result =
                engine.raw.syscall(
                    arch.seccompSyscallNumber.toLong(),
                    NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
                    NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER),
                    NativeArg.MemoryArg(sockFprog),
                )
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) {
                return@repeat
            }
            return result.getFdOrThrow("seccomp(NEW_LISTENER)", FileDescriptorRole.SeccompNotif)
        }
        error("seccomp(NEW_LISTENER) interrupted after $maxAttempts attempts")
    }

    private fun normalizeListenerDescriptor(
        engine: NativeEngine,
        rawListener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val safeListener =
            if (rawListener.value < MIN_NON_STDIO_FD) {
                duplicateAboveStdio(engine, rawListener)
            } else {
                ResourceRetirement.runWithRollback(
                    action = {
                        engine.raw
                            .fcntl(rawListener, NativeConstants.F_SETFD, NativeConstants.FD_CLOEXEC.toLong())
                            .getOrThrow("fcntl(notif, F_SETFD, FD_CLOEXEC)")
                        rawListener
                    },
                    rollback = { closeIfLive(engine, rawListener) },
                )
            }
        return ResourceRetirement.runWithRollback(
            action = {
                val flags =
                    engine.raw
                        .fcntl(safeListener, NativeConstants.F_GETFL, 0L)
                        .getOrThrow("fcntl(notif, F_GETFL)")
                engine.raw
                    .fcntl(safeListener, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK)
                    .getOrThrow("fcntl(notif, F_SETFL, O_NONBLOCK)")
                safeListener
            },
            rollback = { closeIfLive(engine, safeListener) },
        )
    }

    private fun duplicateAboveStdio(
        engine: NativeEngine,
        original: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val duplicated =
            ResourceRetirement.runWithRollback(
                action = {
                    engine.raw
                        .fcntl(original, NativeConstants.F_DUPFD_CLOEXEC, MIN_NON_STDIO_FD)
                        .getFdOrThrow("fcntl(notif, F_DUPFD_CLOEXEC)", FileDescriptorRole.SeccompNotif)
                },
                rollback = { closeIfLive(engine, original) },
            )
        return ResourceRetirement.runWithRollback(
            action = {
                closeIfLive(engine, original)
                duplicated
            },
            rollback = { closeIfLive(engine, duplicated) },
        )
    }

    private fun closeIfLive(
        engine: NativeEngine,
        fd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    ) {
        if (fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }
}
