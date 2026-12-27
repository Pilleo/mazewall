package io.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Captured stdout/stderr output and exit status from [SandboxedProcess.captureOutput].
 */
@ApiStatus.Experimental
@MazewallExperimental
public data class CapturedOutput(
    public val exitCode: Int,
    public val stdout: ByteArray,
    public val stderr: ByteArray,
    public val stdoutTruncated: Boolean = false,
    public val stderrTruncated: Boolean = false,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is CapturedOutput &&
                    exitCode == other.exitCode &&
                    stdout.contentEquals(other.stdout) &&
                    stderr.contentEquals(other.stderr) &&
                    stdoutTruncated == other.stdoutTruncated &&
                    stderrTruncated == other.stderrTruncated
            )

    override fun hashCode(): Int {
        var result = exitCode
        result = 31 * result + stdout.contentHashCode()
        result = 31 * result + stderr.contentHashCode()
        result = 31 * result + stdoutTruncated.hashCode()
        result = 31 * result + stderrTruncated.hashCode()
        return result
    }

    override fun toString(): String =
        "CapturedOutput(exitCode=$exitCode, stdoutBytes=${stdout.size}, stderrBytes=${stderr.size}, " +
            "stdoutTruncated=$stdoutTruncated, stderrTruncated=$stderrTruncated)"
}

/**
 * Handle to a running sandboxed OS process launched by [MazewallProcess].
 *
 * Uses event-driven `pidfd`/`epoll` waiting rather than polling, keeps all stream I/O
 * carrier-pinning-free on Virtual Threads, and executes [onExit] continuations on an
 * unrestricted executor. Call [close] (or use `use { ... }`) to release parent pipe
 * streams and any [proxyChannel] deterministically.
 */
@ApiStatus.Experimental
@MazewallExperimental
public abstract class SandboxedProcess internal constructor() :
    Process(),
    AutoCloseable {
    /**
     * Host endpoint for [ProcessNetworkPolicy.PreConnectedProxy.SocketPair], or `null` for all
     * other network policies (including [ProcessNetworkPolicy.PreConnectedProxy.UnixSocket]).
     */
    public abstract val proxyChannel: SubprocessChannel?

    /** Waits up to [timeout]; on expiry, terminates the process group/subtree and throws [TimeoutException]. */
    @Throws(TimeoutException::class, InterruptedException::class)
    public abstract fun runAndWait(timeout: Duration): Int

    /**
     * Concurrently drains stdout and stderr while waiting up to [timeout], avoiding 64 KiB pipe
     * buffer deadlocks, and closes the process handles in `finally`.
     *
     * Output beyond [maxBytes] per stream is discarded while continuing to drain until EOF; the
     * corresponding truncation flag in [CapturedOutput] is set.
     */
    @Throws(TimeoutException::class, InterruptedException::class)
    public abstract fun captureOutput(
        timeout: Duration,
        maxBytes: Int = DEFAULT_CAPTURE_CAP,
    ): CapturedOutput

    /** Zero-polling wait backed by [CompletableFuture]; JDK 24+ `Process.waitFor(Duration)` delegates here. */
    @Throws(InterruptedException::class)
    abstract override fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean

    /** Completes on an unrestricted executor, never on the internal `epoll` poller thread. */
    abstract override fun onExit(): CompletableFuture<Process>

    /** Idempotently closes parent stdin/stdout/stderr streams and any [proxyChannel]. */
    abstract override fun close()

    public companion object {
        /** Default per-stream byte cap (16 MiB) for [captureOutput]. */
        public const val DEFAULT_CAPTURE_CAP: Int = 16 * 1024 * 1024
    }
}
