package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.platform.fd.CleanupFailures

internal sealed interface CanonicalAcquisitionState {
    data object New : CanonicalAcquisitionState

    data class Starting(
        val startActor: Thread,
    ) : CanonicalAcquisitionState

    data object Active : CanonicalAcquisitionState

    data object Retiring : CanonicalAcquisitionState

    data object Complete : CanonicalAcquisitionState

    data object Unknown : CanonicalAcquisitionState
}

internal sealed interface CanonicalHelperLifecycle {
    val managerOrNull: SupervisorDaemonManager?
        get() =
            when (this) {
                None -> null
                is Starting -> manager
                is Running -> manager
                is Stopped -> manager
            }

    val contextOrNull: SupervisorContext?
        get() =
            when (this) {
                None, is Starting -> null
                is Running -> context
                is Stopped -> context
            }

    val isRunning: Boolean
        get() = this is Running

    data object None : CanonicalHelperLifecycle

    data class Starting(
        val manager: SupervisorDaemonManager,
    ) : CanonicalHelperLifecycle

    data class Running(
        val manager: SupervisorDaemonManager,
        val context: SupervisorContext,
    ) : CanonicalHelperLifecycle

    data class Stopped(
        val manager: SupervisorDaemonManager,
        val context: SupervisorContext?,
    ) : CanonicalHelperLifecycle
}

internal data class CanonicalDispatchState(
    val entered: Boolean = false,
    val finished: Boolean = false,
    val returned: Boolean = false,
    val neverStarted: Boolean = false,
) {
    fun canEnter(): Boolean = !entered && !neverStarted

    fun markEntered(): CanonicalDispatchState = copy(entered = true)

    fun markNeverStarted(): CanonicalDispatchState = copy(neverStarted = true)

    fun markFinished(): CanonicalDispatchState {
        check(entered && !finished)
        return copy(finished = true)
    }

    fun markReturned(): CanonicalDispatchState = copy(returned = true)

    fun physicallyExited(terminated: Boolean): Boolean =
        (finished || neverStarted || (returned && !entered)) &&
            (neverStarted || returned || terminated)
}

private class FailureSlot {
    @Volatile
    var failure: Throwable? = null
        private set

    private var delivered = false

    var unknown: Boolean = false
        private set

    fun overwrite(cause: Throwable) {
        failure = cause
    }

    fun recordFirst(
        cause: Throwable,
        markUnknown: Boolean = false,
    ) {
        if (failure == null) failure = cause
        if (markUnknown) unknown = true
    }

    fun markUnknown() {
        unknown = true
    }

    fun markDeliveredIfSame(error: Error) {
        if (failure === error) delivered = true
    }

    fun undeliveredErrorOrNull(): Error? {
        val current = failure
        return if (current is Error && !delivered) current else null
    }
}

internal class CanonicalFailureLedger {
    private val install = FailureSlot()
    private val caller = FailureSlot()
    private val cleanup = FailureSlot()
    private val metadata = FailureSlot()
    private val allSlots = arrayOf(install, caller, cleanup, metadata)
    private val mergeableSlots = arrayOf(install, caller, cleanup)

    val installFailure: Throwable?
        get() = install.failure

    val callerFailure: Throwable?
        get() = caller.failure

    val cleanupFailure: Throwable?
        get() = cleanup.failure

    val metadataFailure: Throwable?
        get() = metadata.failure

    @Volatile
    var primary: Throwable? = null
        private set

    val installUnknown: Boolean
        get() = install.unknown

    val cleanupUnknown: Boolean
        get() = cleanup.unknown

    val metadataUnknown: Boolean
        get() = metadata.unknown

    val isHistoryOnlyHelperEligible: Boolean
        get() = cleanup.unknown && !metadata.unknown && !install.unknown

    val retirementTerminalUnknown: Boolean
        get() = install.failure != null || install.unknown || cleanup.unknown || metadata.unknown

    val claimBlockedByUnknown: Boolean
        get() = cleanup.unknown || metadata.unknown

    fun selectPrimary(failure: Throwable) {
        val prior = primary
        if (prior == null || (failure is Error && prior !is Error)) primary = failure
    }

    fun seedPrimaryForTest(failure: Throwable) {
        selectPrimary(failure)
    }

    fun recordInstall(failure: Throwable) {
        install.overwrite(failure)
        selectPrimary(failure)
    }

    fun recordCaller(failure: Throwable) {
        caller.recordFirst(failure)
        selectPrimary(failure)
    }

    fun recordCleanup(failure: Throwable) {
        cleanup.recordFirst(failure, markUnknown = true)
        selectPrimary(failure)
    }

    fun recordMetadata(failure: Throwable) {
        metadata.recordFirst(failure, markUnknown = true)
        selectPrimary(failure)
    }

    fun markInstallUnknown() {
        install.markUnknown()
    }

    fun markDelivered(failure: Error) {
        for (slot in allSlots) {
            slot.markDeliveredIfSame(failure)
        }
    }

    fun nextUndeliveredError(): Error? = allSlots.firstNotNullOfOrNull { it.undeliveredErrorOrNull() }

    fun mergePrimaryWithFailures(selected: Throwable): Throwable {
        var merged = selected
        for (slot in mergeableSlots) {
            slot.failure?.let { merged = CleanupFailures.merge(merged, it) }
        }
        return merged
    }

    fun updatePrimaryIfSame(
        selected: Throwable,
        merged: Throwable,
    ) {
        if (primary === selected) primary = merged
    }

    fun unknownHistory(): Throwable = primary ?: install.failure ?: IllegalStateException("Runtime acquisition outcome is unknown")
}
