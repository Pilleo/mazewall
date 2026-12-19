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

internal class CanonicalFailureLedger {
    @Volatile
    var installFailure: Throwable? = null
        private set

    @Volatile
    var callerFailure: Throwable? = null
        private set

    @Volatile
    var cleanupFailure: Throwable? = null
        private set

    @Volatile
    var metadataFailure: Throwable? = null
        private set

    @Volatile
    var primary: Throwable? = null
        private set

    private var installDelivered = false
    private var callerDelivered = false
    private var cleanupDelivered = false
    private var metadataDelivered = false

    var installUnknown: Boolean = false
        private set

    var cleanupUnknown: Boolean = false
        private set

    var metadataUnknown: Boolean = false
        private set

    val isHistoryOnlyHelperEligible: Boolean
        get() = cleanupUnknown && !metadataUnknown && !installUnknown

    val retirementTerminalUnknown: Boolean
        get() = installFailure != null || installUnknown || cleanupUnknown || metadataUnknown

    val claimBlockedByUnknown: Boolean
        get() = cleanupUnknown || metadataUnknown

    fun selectPrimary(failure: Throwable) {
        val prior = primary
        if (prior == null || (failure is Error && prior !is Error)) primary = failure
    }

    fun seedPrimaryForTest(failure: Throwable) {
        selectPrimary(failure)
    }

    fun recordInstall(failure: Throwable) {
        installFailure = failure
        selectPrimary(failure)
    }

    fun recordCaller(failure: Throwable) {
        if (callerFailure == null) callerFailure = failure
        selectPrimary(failure)
    }

    fun recordCleanup(failure: Throwable) {
        if (cleanupFailure == null) cleanupFailure = failure
        selectPrimary(failure)
        cleanupUnknown = true
    }

    fun recordMetadata(failure: Throwable) {
        if (metadataFailure == null) metadataFailure = failure
        selectPrimary(failure)
        metadataUnknown = true
    }

    fun markInstallUnknown() {
        installUnknown = true
    }

    fun markDelivered(failure: Error) {
        if (installFailure === failure) installDelivered = true
        if (callerFailure === failure) callerDelivered = true
        if (cleanupFailure === failure) cleanupDelivered = true
        if (metadataFailure === failure) metadataDelivered = true
    }

    fun nextUndeliveredError(): Error? {
        val install = installFailure
        val caller = callerFailure
        val cleanup = cleanupFailure
        val metadata = metadataFailure
        return when {
            install is Error && !installDelivered -> install
            caller is Error && !callerDelivered -> caller
            cleanup is Error && !cleanupDelivered -> cleanup
            metadata is Error && !metadataDelivered -> metadata
            else -> null
        }
    }

    fun mergePrimaryWithFailures(selected: Throwable): Throwable {
        var merged = selected
        installFailure?.let { merged = CleanupFailures.merge(merged, it) }
        callerFailure?.let { merged = CleanupFailures.merge(merged, it) }
        cleanupFailure?.let { merged = CleanupFailures.merge(merged, it) }
        return merged
    }

    fun updatePrimaryIfSame(
        selected: Throwable,
        merged: Throwable,
    ) {
        if (primary === selected) primary = merged
    }

    fun unknownHistory(): Throwable = primary ?: installFailure ?: IllegalStateException("Runtime acquisition outcome is unknown")
}
