package dev.mazewall.platform.seccomp

import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.typed
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg

private const val DEFAULT_NOTIF_IOCTL_ATTEMPTS = 8
private const val MIN_NON_STDIO_FD = 3L

/** Closed outcome of a `SECCOMP_IOCTL_NOTIF_ID_VALID` check. */
@MazewallInternal
public sealed interface NotifValidity {
    public data object Valid : NotifValidity

    public data object Gone : NotifValidity

    public data object Interrupted : NotifValidity

    public data class Failed(
        public val errno: Int,
    ) : NotifValidity
}

/**
 * Proof token witnessing that `SECCOMP_IOCTL_NOTIF_ID_VALID` succeeded for [notificationId].
 * Constructors are module-internal so only [UserNotifValidation] can mint tokens.
 */
@MazewallInternal
public sealed interface NotifValidated {
    public val notificationId: Long

    /** Validated before reading tracee memory or dispatching an out-of-process read. */
    @MazewallInternal
    public class PreRead internal constructor(
        override val notificationId: Long,
    ) : NotifValidated

    /** Validated after reading tracee memory / completing a helper stage, before committing or replying. */
    @MazewallInternal
    public class PostRead internal constructor(
        override val notificationId: Long,
    ) : NotifValidated
}

/**
 * Shared seccomp USER_NOTIF listener installation and TOCTOU notification validation.
 */
@MazewallInternal
public object UserNotifValidation {
    context(arena: NativeArena)
    public fun validatePreRead(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        id: Long,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): NotifValidated.PreRead? =
        if (isNotificationValid(raw, listenerFd, id, arena, maxAttempts)) {
            NotifValidated.PreRead(id)
        } else {
            null
        }

    context(arena: NativeArena)
    public fun validatePostRead(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        preRead: NotifValidated.PreRead,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): NotifValidated.PostRead? =
        if (isNotificationValid(raw, listenerFd, preRead.notificationId, arena, maxAttempts)) {
            NotifValidated.PostRead(preRead.notificationId)
        } else {
            null
        }

    context(arena: NativeArena)
    public fun revalidate(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        proof: NotifValidated,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): NotifValidated.PostRead? =
        if (isNotificationValid(raw, listenerFd, proof.notificationId, arena, maxAttempts)) {
            NotifValidated.PostRead(proof.notificationId)
        } else {
            null
        }

    context(arena: NativeArena)
    public fun <T, R> withValidatedRead(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        id: Long,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
        onInvalid: () -> R,
        read: (NotifValidated.PreRead) -> T,
        commit: (T, NotifValidated.PostRead) -> R,
    ): R {
        val preRead = validatePreRead(raw, listenerFd, id, maxAttempts) ?: return onInvalid()
        val observed = read(preRead)
        val postRead = validatePostRead(raw, listenerFd, preRead, maxAttempts) ?: return onInvalid()
        return commit(observed, postRead)
    }

    /**
     * Checks `SECCOMP_IOCTL_NOTIF_ID_VALID` using a caller-owned [scratchBuf] of at least 8 bytes
     * so shared arenas never leak per-call allocations.
     */
    public fun checkNotificationValidity(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        id: Long,
        scratchBuf: ManagedSegment,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): NotifValidity {
        require(maxAttempts > 0) { "maxAttempts must be positive" }
        require(scratchBuf.byteSize() >= Long.SIZE_BYTES.toLong()) {
            "scratchBuf must be at least ${Long.SIZE_BYTES} bytes, got ${scratchBuf.byteSize()}"
        }
        scratchBuf.writeLong(0L, id)
        val payload = scratchBuf.typed<IoctlPayload.SeccompNotifId>()
        var outcome: NotifValidity = NotifValidity.Interrupted
        var attempt = 0
        while (attempt < maxAttempts && outcome === NotifValidity.Interrupted) {
            outcome =
                when (val result = raw.ioctl(listenerFd, IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID, payload)) {
                    is LinuxNative.SyscallResult.Success -> NotifValidity.Valid
                    is LinuxNative.SyscallResult.Error ->
                        when (result.errno) {
                            NativeConstants.EINTR -> NotifValidity.Interrupted
                            NativeConstants.ENOENT -> NotifValidity.Gone
                            else -> NotifValidity.Failed(result.errno)
                        }
                }
            attempt++
        }
        return outcome
    }

    public fun isNotificationValid(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        id: Long,
        // SUPPRESSION-RATIONALE: [compat-shim] Parameter retained for binary/source compatibility with :enforcer callers while avoiding shared-arena leaks.
        @Suppress("UNUSED_PARAMETER") arena: NativeArena,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): Boolean =
        NativeArena.ofConfined().use { scratch ->
            val buf = scratch.allocate(Long.SIZE_BYTES.toLong(), Long.SIZE_BYTES.toLong())
            checkNotificationValidity(raw, listenerFd, id, buf, maxAttempts) is NotifValidity.Valid
        }

    public fun installUserNotifFilter(
        engine: NativeEngine,
        arch: Arch,
        sockFprog: dev.mazewall.ffi.memory.ManagedSegment,
        maxAttempts: Int = DEFAULT_NOTIF_IOCTL_ATTEMPTS,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val rawListener = installListenerWithEintrRetry(engine, arch, sockFprog, maxAttempts)
        return normalizeListenerDescriptor(engine, rawListener)
    }

    private fun installListenerWithEintrRetry(
        engine: NativeEngine,
        arch: Arch,
        sockFprog: dev.mazewall.ffi.memory.ManagedSegment,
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
