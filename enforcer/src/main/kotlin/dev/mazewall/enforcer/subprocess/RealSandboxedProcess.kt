package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.CapturedOutput
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.SubprocessChannel
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.SubprocessSocketChannel
import java.io.InputStream
import java.io.OutputStream
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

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
    private val cgroupScope: SubprocessCgroupScope? = null,
) : SandboxedProcess() {
    private val closed = AtomicBoolean(false)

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
        val totalNanos = SandboxedProcessSupport.saturatedNanos(timeout)
        if (waitFor(totalNanos, TimeUnit.NANOSECONDS)) {
            return exitValue()
        }
        destroyForcibly()
        val _ = reaper.waitFor(TIMEOUT_REAP_GRACE_SECONDS, TimeUnit.SECONDS)
        throw TimeoutException("Sandboxed process ${reaper.pid} timed out after $timeout")
    }

    @Throws(TimeoutException::class, InterruptedException::class)
    override fun captureOutput(
        timeout: Duration,
        maxBytes: Int,
    ): CapturedOutput = SandboxedProcessSupport.captureOutput(this, timeout, maxBytes, "Sandboxed process")

    override fun close() {
        try {
            SandboxedProcessSupport.closeResources(closed, stdinStream, stdoutStream, stderrStream, proxyChannel)
        } finally {
            cgroupScope?.killAndRelease()
        }
    }

    internal fun detachMonitoringAndCloseStreams() {
        val retirement = ResourceRetirement()
        retirement.attempt { close() }
        retirement.attempt { reaper.detach() }
        retirement.finish()
    }

    override fun destroy() {
        reaper.destroy()
    }

    override fun destroyForcibly(): Process {
        try {
            reaper.destroyForcibly()
        } finally {
            cgroupScope?.killAndRelease()
        }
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
    }
}
