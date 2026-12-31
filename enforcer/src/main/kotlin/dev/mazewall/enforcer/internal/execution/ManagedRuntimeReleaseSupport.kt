package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.ManagedRuntime.RuntimeState
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.atomic.AtomicReference

internal fun awaitHelperSweepFlow(
    shared: RuntimeState,
    manager: ThreadPoolExecutor,
    lock: Any,
    helperSweep: HelperSweepController,
    helperDrainFailure: AtomicReference<Throwable?>,
    deadline: Deadline,
    mayAwait: () -> Boolean,
    retainFailure: (Any, AtomicReference<Throwable?>, Throwable) -> Unit,
    nativeEngine: dev.mazewall.platform.engine.NativeEngine,
): Future<*>? =
    helperSweep.awaitSweep(deadline, mayAwait) { retry, liveRetryEligible ->
        FutureTask {
            FailureBoundary
                .captureThrowable {
                executeConfinedSweep(shared, manager, deadline, retry, liveRetryEligible) { res ->
                    FailureBoundary
                        .captureThrowable {
                        res.retryConfinedRetirement(ConfinedDeadline.mint(nativeEngine, deadline::remainingNanos))
                    }?.let { failure ->
                        if (failure is Error) throw failure
                        retainFailure(lock, helperDrainFailure, failure)
                    }
                }
            }?.let { failure ->
                retainFailure(lock, helperDrainFailure, failure)
                throw failure
            }
        }
    }

internal fun releaseScopingOnManagerFlow(
    shared: RuntimeState,
    preparation: ScopingPreparation,
    lock: Any,
    mayRelease: () -> Boolean,
    runNativeSteps: (ScopingPreparation.State.Retiring) -> ScopingPreparation.State.Retiring,
    releaseCarrierHelper: (ScopingPreparation.State.Retiring) -> Pair<ScopingPreparation.State.Retiring, Error?>,
    rethrowFailure: (Error?) -> Unit,
) {
    var retiring = claimRetainedForScopingRelease(shared, preparation, mayRelease)
    var fatalFailure: Error? = null
    try {
        FailureBoundary
            .captureThrowable {
            retiring = runNativeSteps(retiring)
            val helperResult = releaseCarrierHelper(retiring)
            retiring = helperResult.first
            fatalFailure = helperResult.second
            if (canReleaseScopingLandlock(retiring)) {
                FailureBoundary
                    .captureThrowable {
                    retiring.landlock?.retire()
                    retiring = retiring.copy(progress = retiring.progress.copy(landlockStep = ScopingPreparation.ReleaseStep.Complete))
                }?.let { failure ->
                    retiring = markScopingLandlockUnknown(retiring, failure)
                    fatalFailure = (failure as? Error) ?: fatalFailure
                }
            }
            if (retiring.progress.step == ScopingPreparation.ReleaseStage.RESOURCES) {
                FailureBoundary
                    .captureThrowable {
                    closeRetainedScopingResources(retiring)
                    retiring = retiring.copy(
                        progress = retiring.progress.copy(
                            step = ScopingPreparation.ReleaseStage.SETTLED,
                            resourceStep = ScopingPreparation.ReleaseStep.Complete,
                        ),
                    )
                }?.let { failure ->
                    retiring = markScopingResourceUnknown(retiring, failure)
                    fatalFailure = (failure as? Error) ?: fatalFailure
                }
            }
        }?.let { failure ->
            retiring = markScopingNativeUnknown(retiring, failure)
            fatalFailure = (failure as? Error) ?: fatalFailure
        }
    } finally {
        val effects = synchronized(lock) { transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ReleaseCompleted(retiring)) }
        check(ScopingPreparation.Effect.Notify in effects)
    }
    rethrowFailure(fatalFailure)
}
