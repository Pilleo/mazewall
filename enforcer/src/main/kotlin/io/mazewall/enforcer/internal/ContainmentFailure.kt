package io.mazewall.enforcer.internal

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.diagnostics.ContainmentViolationDetector
import io.mazewall.platform.fd.CleanupFailures

/** The existing detector is shared by borrowed and owned execution boundaries. */
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Isolate ViolationMatcher Throwables fatal-first so invocation delivery always settles.
internal fun containmentFailureForCaller(failure: Throwable): Throwable {
    if (failure !is Exception) return failure
    val diagnostic = try {
        ContainmentViolationDetector.diagnose(failure)
    } catch (diagnosis: Throwable) {
        return CleanupFailures.merge(failure, diagnosis)
    }
    val structured = diagnostic?.violation
    return when {
        diagnostic == null -> failure
        failure === structured -> checkNotNull(structured)
        else ->
            ContainmentViolationException(
                message = "Task reported a containment policy violation",
                cause = failure,
                errno = structured?.errno,
                syscallNr = structured?.syscallNr,
                evidence = diagnostic.evidence,
            )
    }
}
