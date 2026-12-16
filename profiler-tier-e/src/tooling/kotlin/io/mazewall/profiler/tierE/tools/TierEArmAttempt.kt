package io.mazewall.profiler.tierE.tools

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.NoSuchAlgorithmException
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeoutException

/** A failed controller is never reclassified as a successful measured arm. */
public object TierEArmAttempt {
    public fun run(
        artifact: Path,
        execute: () -> Unit,
    ): Int =
        try {
            execute()
            0
        } catch (failure: IOException) {
            recordFailure(artifact, failure)
        } catch (failure: IllegalStateException) {
            recordFailure(artifact, failure)
        } catch (failure: IllegalArgumentException) {
            recordFailure(artifact, failure)
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            recordFailure(artifact, failure)
        } catch (failure: ExecutionException) {
            recordFailure(artifact, failure)
        } catch (failure: TimeoutException) {
            recordFailure(artifact, failure)
        } catch (failure: NoSuchElementException) {
            recordFailure(artifact, failure)
        } catch (failure: NoSuchAlgorithmException) {
            recordFailure(artifact, failure)
        } catch (failure: SecurityException) {
            recordFailure(artifact, failure)
        }

    private fun recordFailure(
        artifact: Path,
        failure: Exception,
    ): Int {
        try {
            Files.writeString(artifact.resolve("runner-failure.txt"), failure.stackTraceToString())
        } catch (recordFailure: IOException) {
            failure.addSuppressed(recordFailure)
            throw failure
        } catch (recordFailure: SecurityException) {
            failure.addSuppressed(recordFailure)
            throw failure
        }
        return 1
    }
}
