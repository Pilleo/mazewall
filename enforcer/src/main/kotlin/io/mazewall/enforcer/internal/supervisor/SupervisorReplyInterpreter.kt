package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.IoctlPayload
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.SeccompNotifAddFdSegment
import io.mazewall.ffi.memory.fill
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.typed
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.NewFdFlags
import io.mazewall.platform.seccomp.NotifValidated
import io.mazewall.platform.seccomp.UserNotifReply
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.UserNotifValidation

internal sealed interface FdInjectionResult {
    data class Injected(
        val fd: Int,
    ) : FdInjectionResult

    data class Failed(
        val errno: Int,
    ) : FdInjectionResult
}

/** Authoritative terminal kernel operations. Failure never escapes into another reply attempt. */
internal class SupervisorReplyInterpreter(
    private val engine: NativeEngine,
    private val listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
) {
    context(arena: NativeArena)
    fun validatePreRead(id: Long): NotifValidated.PreRead? = UserNotifValidation.validatePreRead(engine.raw, listener, id, MAX_IOCTL_ATTEMPTS)

    context(arena: NativeArena)
    fun validatePostRead(preRead: NotifValidated.PreRead): NotifValidated.PostRead? = UserNotifValidation.validatePostRead(engine.raw, listener, preRead, MAX_IOCTL_ATTEMPTS)

    context(arena: NativeArena)
    fun revalidate(proof: NotifValidated): NotifValidated.PostRead? = UserNotifValidation.revalidate(engine.raw, listener, proof, MAX_IOCTL_ATTEMPTS)

    // SUPPRESSION-RATIONALE: [host-boundary] Native reply execution errors transition fail-closed to ReplyFailed.unconfirmed.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    fun execute(
        effect: SupervisorReplyEffect,
        context: SupervisorReplyContext,
    ): ReplyExecutionResult =
        try {
            when (effect) {
                SupervisorReplyEffect.Continue -> sendContinue(context)
                is SupervisorReplyEffect.Value -> {
                    UserNotifReply.encodeSuccess(context.response, context.id, effect.value)
                    confirmed(UserNotifReply.send(engine.raw, listener, context.response))
                }
                is SupervisorReplyEffect.Error -> sendError(context, effect.errno)
                is SupervisorReplyEffect.UnsupportedAuthority -> {
                    java.util.logging.Logger
                        .getLogger(SupervisorReplyInterpreter::class.java.name)
                        .warning("Unsupported tracee authority: ${effect.authority}; notification=${context.id}; denied with EPERM")
                    sendError(context, NativeConstants.EPERM)
                }
                is SupervisorReplyEffect.AddFdAndReply -> effect.descriptor.retireAfter { injectReply(context, it, effect.flags) }
                is SupervisorReplyEffect.Recycle -> ReplyExecutionResult.ReplyFailed.unconfirmed(IllegalStateException(effect.reason))
            }
        } catch (expectedReplyFailure: Exception) {
            ReplyExecutionResult.ReplyFailed.unconfirmed(expectedReplyFailure)
        }

    context(arena: NativeArena)
    private fun injectReply(
        context: SupervisorReplyContext,
        descriptor: SupervisorOwnedFd,
        flags: NewFdFlags,
    ): ReplyExecutionResult =
        when (val result = inject(context.id, descriptor, flags, NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt())) {
            is FdInjectionResult.Injected -> ReplyExecutionResult.ReplySucceeded
            is FdInjectionResult.Failed -> ReplyExecutionResult.ReplyFailed(
                IllegalStateException("Supervisor ADDFD reply failed with errno=${result.errno}"),
                UserNotifReplyResult.fromErrno(result.errno, UserNotifReplyResult.Operation.ADDFD),
            )
        }

    /** Admission overload consumes the reactor's terminal lease even on EINTR. */
    fun rejectOverload(context: SupervisorReplyContext): UserNotifReplyResult {
        UserNotifReply.encodeError(context.response, context.id, NativeConstants.EAGAIN)
        return UserNotifReply.send(engine.raw, listener, context.response, maxAttempts = 1)
    }

    private fun sendContinue(context: SupervisorReplyContext): ReplyExecutionResult {
        UserNotifReply.encodeContinue(context.response, context.id)
        return confirmed(UserNotifReply.send(engine.raw, listener, context.response))
    }

    private fun sendError(
        context: SupervisorReplyContext,
        errno: Int,
    ): ReplyExecutionResult {
        UserNotifReply.encodeError(context.response, context.id, errno)
        return confirmed(UserNotifReply.send(engine.raw, listener, context.response, maxAttempts = if (errno == NativeConstants.EAGAIN) 1 else 8))
    }

    private fun confirmed(result: UserNotifReplyResult): ReplyExecutionResult =
        when (result) {
            UserNotifReplyResult.Sent -> ReplyExecutionResult.ReplySucceeded
            UserNotifReplyResult.NotificationGone -> ReplyExecutionResult.ReplyFailed(
                IllegalStateException("Supervisor notification expired before kernel reply"),
                UserNotifReplyResult.NotificationGone,
            )
            is UserNotifReplyResult.Failed -> ReplyExecutionResult.ReplyFailed(IllegalStateException("Supervisor kernel reply failed with errno=${result.errno}"), result)
        }

    context(arena: NativeArena)
    private fun inject(
        id: Long,
        descriptor: SupervisorOwnedFd,
        flags: NewFdFlags,
        operation: Int,
    ): FdInjectionResult {
        val add = SeccompNotifAddFdSegment.of(arena.allocate(Layouts.SECCOMP_NOTIF_ADDFD))
        add.managed.fill(0)
        add.setId(id)
        add.setFlags(operation)
        add.setSrcfd(descriptor.handle.value)
        add.setNewfdFlags(flags.value)
        repeat(MAX_IOCTL_ATTEMPTS) {
            val result = engine.raw.ioctl(listener, IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD, add.managed.typed<IoctlPayload.SeccompNotifAddFd>())
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) return@repeat
            return when (result) {
                is LinuxNative.SyscallResult.Error -> FdInjectionResult.Failed(result.errno)
                is LinuxNative.SyscallResult.Success ->
                    if (result.value in 0..Int.MAX_VALUE.toLong()) FdInjectionResult.Injected(result.value.toInt()) else FdInjectionResult.Failed(NativeConstants.EIO)
            }
        }
        return FdInjectionResult.Failed(NativeConstants.EINTR)
    }

    private companion object {
        const val MAX_IOCTL_ATTEMPTS = 8
    }
}
