package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.fd.FailureBoundary

internal class SupervisorRouteCompletion {
    fun reportUncaught(failure: Throwable) {
        val worker = Thread.currentThread()
        val handlerFailure =
            FailureBoundary.captureThrowable {
                worker.uncaughtExceptionHandler.uncaughtException(worker, failure)
            }
        if (handlerFailure != null && handlerFailure !== failure) {
            // Match JVM uncaught-handler isolation, while retaining secondary evidence.
            failure.addSuppressed(handlerFailure)
        }
    }
}
