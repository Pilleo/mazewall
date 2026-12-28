package io.mazewall.enforcer.internal

import io.mazewall.enforcer.api.ContainmentViolationDetector
import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FailureBoundary

/** The existing detector is shared by borrowed and owned execution boundaries. */
internal fun containmentFailureForCaller(failure: Throwable): Throwable {
    if (failure !is Exception) return failure
    var diagnosisFailure: Throwable? = null
    val diagnostic =
        FailureBoundary.runCatchingAll(
            action = { ContainmentViolationDetector.diagnose(failure) },
            onFailure = { diagnosis ->
                diagnosisFailure = diagnosis
                null
            },
        )
    diagnosisFailure?.let { return CleanupFailures.merge(failure, it) }
    val structured = diagnostic?.violation
    return when {
        diagnostic == null -> failure
        structured != null && failure === structured -> structured
        else ->
            ContainmentViolationException(
                message = "Task reported a containment policy violation",
                cause = failure,
                errno = structured?.errno,
                syscallNr = structured?.syscallNr,
                evidence = diagnostic.evidence,
                syscall = structured?.syscall,
                arch = structured?.arch,
                errnoName = structured?.errnoName,
            )
    }
}
