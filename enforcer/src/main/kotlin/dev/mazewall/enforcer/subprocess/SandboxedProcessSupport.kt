package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.CapturedOutput
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.SubprocessChannel
import dev.mazewall.platform.fd.ResourceRetirement
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Shared lifecycle and concurrent pipe-draining helpers for [SandboxedProcess] implementations. */
@OptIn(MazewallExperimental::class)
internal object SandboxedProcessSupport {
    private const val READ_BUFFER_BYTES = 8 * 1024
    private const val TIMEOUT_REAP_GRACE_SECONDS = 2L
    private const val DRAIN_JOIN_GRACE_MILLIS = 2_000L
    private const val NANOS_PER_SECOND = 1_000_000_000L
    private val MAX_SAFE_SECONDS: Long = (Long.MAX_VALUE / NANOS_PER_SECOND) - 1L

    fun saturatedNanos(timeout: Duration): Long {
        val seconds = timeout.seconds
        if (seconds > MAX_SAFE_SECONDS) {
            return Long.MAX_VALUE
        }
        return (seconds * NANOS_PER_SECOND) + timeout.nano
    }

    fun closeResources(
        closed: AtomicBoolean,
        stdinStream: OutputStream,
        stdoutStream: InputStream,
        stderrStream: InputStream,
        proxyChannel: SubprocessChannel?,
        extraCleanup: (() -> Unit)? = null,
    ) {
        if (!closed.compareAndSet(false, true)) return
        val retirement = ResourceRetirement()
        retirement.attempt { stdinStream.close() }
        retirement.attempt { stdoutStream.close() }
        retirement.attempt { stderrStream.close() }
        if (proxyChannel != null) {
            retirement.attempt { proxyChannel.close() }
        }
        if (extraCleanup != null) {
            retirement.attempt(extraCleanup)
        }
        retirement.finish()
    }

    @Throws(TimeoutException::class, InterruptedException::class)
    fun captureOutput(
        process: SandboxedProcess,
        timeout: Duration,
        maxBytes: Int,
        label: String,
    ): CapturedOutput {
        require(!timeout.isNegative) { "timeout must not be negative: $timeout" }
        require(maxBytes >= 0) { "maxBytes must not be negative: $maxBytes" }
        val stdoutResult = AtomicReference<DrainResult>(DrainResult.EMPTY)
        val stderrResult = AtomicReference<DrainResult>(DrainResult.EMPTY)
        val stdoutFailure = AtomicReference<Throwable?>()
        val stderrFailure = AtomicReference<Throwable?>()
        val stdoutThread = startDrainThread("mazewall-stdout-drain", process.inputStream, maxBytes, stdoutResult, stdoutFailure)
        val stderrThread = startDrainThread("mazewall-stderr-drain", process.errorStream, maxBytes, stderrResult, stderrFailure)
        val totalNanos = saturatedNanos(timeout)
        val startNanos = System.nanoTime()
        try {
            val exited = process.waitFor(totalNanos, TimeUnit.NANOSECONDS)
            if (!exited) {
                process.destroyForcibly()
                val _ = process.waitFor(TIMEOUT_REAP_GRACE_SECONDS, TimeUnit.SECONDS)
                process.close()
                joinDrainThreadsQuietly(stdoutThread, stderrThread)
                throw TimeoutException("$label ${process.pid()} timed out after $timeout")
            }
            val exitCode = process.exitValue()
            val remainingMillis = computeRemainingGraceMillis(startNanos, totalNanos)
            stdoutThread.join(remainingMillis)
            stderrThread.join(remainingMillis)
            if (stdoutThread.isAlive || stderrThread.isAlive) {
                process.close()
                joinDrainThreadsQuietly(stdoutThread, stderrThread)
            }
            rethrowIfFatal(stdoutFailure.get())
            rethrowIfFatal(stderrFailure.get())
            val out = stdoutResult.get()
            val err = stderrResult.get()
            return CapturedOutput(
                exitCode = exitCode,
                stdout = out.bytes,
                stderr = err.bytes,
                stdoutTruncated = out.truncated,
                stderrTruncated = err.truncated,
            )
        } finally {
            process.close()
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture fatal Error from pipe drain thread and rethrow on caller thread after teardown.
    private fun startDrainThread(
        name: String,
        stream: InputStream,
        maxBytes: Int,
        resultRef: AtomicReference<DrainResult>,
        failureRef: AtomicReference<Throwable?>,
    ): Thread =
        Thread.ofPlatform().daemon(true).name(name).start {
            try {
                resultRef.set(drainBounded(stream, maxBytes))
            } catch (_: IOException) {
                // Stream closed on timeout or teardown after partial drain.
            } catch (fatal: Error) {
                failureRef.set(fatal)
                throw fatal
            }
        }

    private fun drainBounded(
        stream: InputStream,
        maxBytes: Int,
    ): DrainResult {
        val output = ByteArrayOutputStream(minOf(maxBytes, READ_BUFFER_BYTES))
        val buffer = ByteArray(READ_BUFFER_BYTES)
        var captured = 0
        var truncated = false
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            if (read == 0) continue
            val allowed = maxBytes - captured
            if (allowed > 0) {
                val toWrite = minOf(read, allowed)
                output.write(buffer, 0, toWrite)
                captured += toWrite
                if (toWrite < read) {
                    truncated = true
                }
            } else {
                truncated = true
            }
        }
        return DrainResult(bytes = output.toByteArray(), truncated = truncated)
    }

    private fun computeRemainingGraceMillis(
        startNanos: Long,
        totalNanos: Long,
    ): Long {
        val elapsed = System.nanoTime() - startNanos
        val remaining = totalNanos - elapsed
        return if (remaining <= 0L) DRAIN_JOIN_GRACE_MILLIS else minOf(DRAIN_JOIN_GRACE_MILLIS, TimeUnit.NANOSECONDS.toMillis(remaining) + 1L)
    }

    private fun joinDrainThreadsQuietly(
        stdoutThread: Thread,
        stderrThread: Thread,
    ) {
        stdoutThread.join(DRAIN_JOIN_GRACE_MILLIS)
        stderrThread.join(DRAIN_JOIN_GRACE_MILLIS)
    }

    private fun rethrowIfFatal(failure: Throwable?) {
        if (failure is Error) throw failure
    }

    private class DrainResult(
        val bytes: ByteArray,
        val truncated: Boolean,
    ) {
        companion object {
            val EMPTY = DrainResult(ByteArray(0), truncated = false)
        }
    }
}
