package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.SandboxedProcess
import io.mazewall.enforcer.api.SubprocessChannel
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.platform.subprocess.SubprocessSocketChannel
import java.io.InputStream
import java.io.OutputStream
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

@OptIn(MazewallExperimental::class)
internal class RealSubprocessChannel(
    private val delegate: SubprocessSocketChannel,
) : SubprocessChannel {
    override val inputStream: InputStream get() = delegate.inputStream

    override val outputStream: OutputStream get() = delegate.outputStream

    override fun shutdownOutput() {
        delegate.shutdownOutput()
    }

    override fun close() {
        delegate.retire()
    }
}

/** Concrete [SandboxedProcess] backed by `:platform`'s `pidfd`/`epoll` reaper and pipe streams. */
@OptIn(MazewallExperimental::class)
internal class RealSandboxedProcess(
    private val reaper: SubprocessReaper,
    private val stdinStream: OutputStream,
    private val stdoutStream: InputStream,
    private val stderrStream: InputStream,
    override val proxyChannel: SubprocessChannel? = null,
) : SandboxedProcess() {
    override fun pid(): Long = reaper.pid

    override fun getOutputStream(): OutputStream = stdinStream

    override fun getInputStream(): InputStream = stdoutStream

    override fun getErrorStream(): InputStream = stderrStream

    override fun isAlive(): Boolean = reaper.isAlive()

    override fun exitValue(): Int = reaper.exitValue()

    @Throws(InterruptedException::class)
    override fun waitFor(): Int = reaper.waitFor()

    @Throws(InterruptedException::class)
    override fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean = reaper.waitFor(timeout, unit)

    @Throws(TimeoutException::class, InterruptedException::class)
    override fun runAndWait(timeout: Duration): Int {
        require(!timeout.isNegative) { "timeout must not be negative: $timeout" }
        val totalNanos = saturatedNanos(timeout)
        if (waitFor(totalNanos, TimeUnit.NANOSECONDS)) {
            return exitValue()
        }
        destroyForcibly()
        val _ = reaper.waitFor(TIMEOUT_REAP_GRACE_SECONDS, TimeUnit.SECONDS)
        throw TimeoutException("Sandboxed process ${reaper.pid} timed out after $timeout")
    }

    override fun destroy() {
        reaper.destroy()
    }

    override fun destroyForcibly(): Process {
        reaper.destroyForcibly()
        return this
    }

    override fun supportsNormalTermination(): Boolean = true

    override fun onExit(): CompletableFuture<Process> = reaper.onExitFuture().thenApply { this }

    override fun toHandle(): ProcessHandle =
        reaper.processHandle
            ?: ProcessHandle.of(reaper.pid).orElseThrow {
                UnsupportedOperationException("ProcessHandle unavailable for exited process ${reaper.pid}")
            }

    private companion object {
        const val TIMEOUT_REAP_GRACE_SECONDS = 2L
        const val NANOS_PER_SECOND = 1_000_000_000L
        val MAX_SAFE_SECONDS: Long = (Long.MAX_VALUE / NANOS_PER_SECOND) - 1L

        fun saturatedNanos(timeout: Duration): Long {
            val seconds = timeout.seconds
            if (seconds > MAX_SAFE_SECONDS) {
                return Long.MAX_VALUE
            }
            return (seconds * NANOS_PER_SECOND) + timeout.nano
        }
    }
}
