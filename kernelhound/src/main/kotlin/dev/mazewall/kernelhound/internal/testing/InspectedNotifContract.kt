@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.syscall.Syscall

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface NotifDecision {
    data object Continue : NotifDecision

    data object ContinueUnstaged : NotifDecision

    class HoldBarrier(
        val timeoutMs: Int,
    ) : NotifDecision

    class FailWithErrno(
        val errno: Int,
    ) : NotifDecision {
        init {
            require(
                errno in TestSupervisorProtocol.MIN_FAULT_ERRNO..TestSupervisorProtocol.MAX_FAULT_ERRNO &&
                    errno != NativeConstants.ENOSYS,
            ) {
                "Invalid fault errno: $errno (expected 1..${TestSupervisorProtocol.MAX_FAULT_ERRNO} and != ENOSYS/${NativeConstants.ENOSYS})"
            }
        }
    }
}

internal class InspectedNotifContext(
    val notifId: Long,
    val tid: Int,
    val syscall: Syscall,
    val syscallNumber: Int,
    val args: LongArray,
    val native: NativeEngine,
    val fdTable: FdDescriptorTable,
    val payloadReader: PayloadMemoryReader,
)

internal interface InspectedNotifHandler {
    fun handle(ctx: InspectedNotifContext): NotifDecision

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {}

    fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean,
    ) {
        onCommit(notifId, valid)
    }

    fun onInspectionExpired(notifId: Long)

    fun onInspectionExpired(
        notifId: Long,
        tid: Int,
        syscallNr: Int,
        syscallName: String?,
    ) {
        onInspectionExpired(notifId)
    }
}
