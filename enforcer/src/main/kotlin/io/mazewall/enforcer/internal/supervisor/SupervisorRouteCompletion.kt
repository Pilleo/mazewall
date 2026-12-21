package io.mazewall.enforcer.internal.supervisor

internal class SupervisorRouteCompletion {
    // SUPPRESSION-RATIONALE: [cleanup-boundary] Matches JVM uncaughtExceptionHandler isolation while retaining handler throwables as suppressed.
    @Suppress("TooGenericExceptionCaught")
    fun reportUncaught(failure: Throwable) {
        val worker = Thread.currentThread()
        try {
            worker.uncaughtExceptionHandler.uncaughtException(worker, failure)
        } catch (expectedHandlerFailure: Throwable) {
            // Match JVM uncaught-handler isolation, while retaining secondary evidence.
            if (expectedHandlerFailure !== failure) failure.addSuppressed(expectedHandlerFailure)
        }
    }
}
