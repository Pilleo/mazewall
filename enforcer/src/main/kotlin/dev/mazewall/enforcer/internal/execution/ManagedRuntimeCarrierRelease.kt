package dev.mazewall.enforcer.internal.execution

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FailureBoundary

internal fun releaseCarrierHelper(initial: ScopingPreparation.State.Retiring): Pair<ScopingPreparation.State.Retiring, Error?> {
    if (initial.progress.step != ScopingPreparation.ReleaseStage.RESOURCES || initial.progress.helperStep != ScopingPreparation.ReleaseStep.NotAttempted) {
        return initial to null
    }
    return FailureBoundary.runCatchingAll(
        action = {
            initial.helperCapture?.close()
            initial.copy(progress = initial.progress.copy(helperStep = ScopingPreparation.ReleaseStep.Complete)) to null
        },
        onFailure = { failure ->
            initial.copy(
                progress = initial.progress.copy(
                    step = ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
                    helperStep = ScopingPreparation.ReleaseStep.Unknown,
                    failure = CleanupFailures.merge(initial.progress.failure, failure),
                ),
            ) to (failure as? Error)
        },
    )
}
