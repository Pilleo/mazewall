package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.CapturedOutput
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.SubprocessChannel
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessPipeCleaner
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.lang.ref.Cleaner
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

private sealed interface RemoteExitState {
    data object Alive : RemoteExitState

    data class Exited(
        val code: Int,
    ) : RemoteExitState
}

private class ExitPipeMonitor(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val exitReadFd: OwnedPipeFd,
    private val exitFuture: CompletableFuture<Int>,
    private val exitStateRef: AtomicReference<RemoteExitState>,
) : Runnable {
    private val token: Long = poller.allocateToken()
    private val bytes = ByteArray(Int.SIZE_BYTES)
    private var collected: Int = 0
    private val closed = AtomicBoolean(false)

    fun start() {
        poller.register(
            token = token,
            fd = exitReadFd,
            events = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP or NativeConstants.EPOLLONESHOT,
            registration = PollerRegistration.Pipe(::onReady),
        )
    }

    override fun run() {
        closeQuietly()
    }

    private fun onReady() {
        if (closed.get() || !exitReadFd.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(Int.SIZE_BYTES.toLong())
            drainExitBytes(buf)
        }
    }

    private fun drainExitBytes(buf: dev.mazewall.ffi.memory.ManagedSegment) {
        while (collected < Int.SIZE_BYTES) {
            when (readOneExitChunk(buf)) {
                ExitReadOutcome.Done -> return
                ExitReadOutcome.WaitEpoll -> {
                    val rearmed =
                        poller.tryRearm(
                            token,
                            exitReadFd,
                            NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP or NativeConstants.EPOLLONESHOT,
                        )
                    if (!rearmed) {
                        finishWithCode(SYNTHETIC_EOF_EXIT)
                    }
                    return
                }
                ExitReadOutcome.Continue -> Unit
            }
        }
    }

    private fun readOneExitChunk(buf: dev.mazewall.ffi.memory.ManagedSegment): ExitReadOutcome {
        val needed = (Int.SIZE_BYTES - collected).toLong()
        return when (val res = engine.memory.read(exitReadFd, buf, needed)) {
            is LinuxNative.SyscallResult.Success -> handleReadCount(buf, res.value.toInt())
            is LinuxNative.SyscallResult.Error -> handleReadErrno(res.errno)
        }
    }

    private fun handleReadCount(
        buf: dev.mazewall.ffi.memory.ManagedSegment,
        count: Int,
    ): ExitReadOutcome {
        if (count <= 0) {
            finishWithCode(SYNTHETIC_EOF_EXIT)
            return ExitReadOutcome.Done
        }
        for (i in 0 until count) {
            bytes[collected++] = buf.readByte(i.toLong())
        }
        if (collected == Int.SIZE_BYTES) {
            val decoded = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt()
            finishWithCode(decoded)
            return ExitReadOutcome.Done
        }
        return ExitReadOutcome.Continue
    }

    private fun handleReadErrno(errno: Int): ExitReadOutcome =
        when (errno) {
            NativeConstants.EINTR -> ExitReadOutcome.Continue
            NativeConstants.EAGAIN -> ExitReadOutcome.WaitEpoll
            else -> {
                finishWithCode(SYNTHETIC_EOF_EXIT)
                ExitReadOutcome.Done
            }
        }

    private sealed interface ExitReadOutcome {
        data object Continue : ExitReadOutcome

        data object WaitEpoll : ExitReadOutcome

        data object Done : ExitReadOutcome
    }

    private fun finishWithCode(code: Int) {
        if (!exitStateRef.compareAndSet(RemoteExitState.Alive, RemoteExitState.Exited(code))) return
        closeQuietly()
        poller.dispatchCompletion { exitFuture.complete(code) }
    }

    private fun closeQuietly() {
        if (!closed.compareAndSet(false, true)) return
        val retirement = ResourceRetirement()
        retirement.attempt { poller.unregister(token, exitReadFd) }
        retirement.attempt {
            if (exitReadFd.isLiveForIo()) exitReadFd.close(engine.fileSystem)
        }
        retirement.finish()
    }

    private companion object {
        const val SYNTHETIC_EOF_EXIT = -1
    }
}

/**
 * Host proxy [SandboxedProcess] for a child spawned inside `SealedProcessSpawner`'s helper.
 *
 * Streams operate directly on host-side `SCM_RIGHTS` pipe/socket FDs and process termination is
 * driven by a 4-byte per-child `exitReadFd` registered on [SubprocessEpollPoller].
 */
@OptIn(MazewallExperimental::class)
internal class RemoteSandboxedProcess internal constructor(
    private val handleId: Long,
    private val childPid: Int,
    private val stdinStream: OutputStream,
    private val stdoutStream: InputStream,
    private val stderrStream: InputStream,
    override val proxyChannel: SubprocessChannel?,
    exitReadFd: OwnedPipeFd,
    engine: NativeEngine,
    poller: SubprocessEpollPoller,
    private val signalSender: (handleId: Long, force: Boolean) -> Unit,
) : SandboxedProcess() {
    private val exitFuture = CompletableFuture<Int>()
    private val exitStateRef = AtomicReference<RemoteExitState>(RemoteExitState.Alive)
    private val closed = AtomicBoolean(false)
    private val monitor = ExitPipeMonitor(engine, poller, exitReadFd, exitFuture, exitStateRef)
    private val cleanable: Cleaner.Cleanable

    init {
        monitor.start()
        cleanable = SubprocessPipeCleaner.CLEANER.register(this, monitor)
    }

    override fun pid(): Long = childPid.toLong()

    override fun getOutputStream(): OutputStream = stdinStream

    override fun getInputStream(): InputStream = stdoutStream

    override fun getErrorStream(): InputStream = stderrStream

    override fun isAlive(): Boolean = exitStateRef.get() is RemoteExitState.Alive

    override fun exitValue(): Int =
        when (val state = checkNotNull(exitStateRef.get())) {
            RemoteExitState.Alive -> throw IllegalThreadStateException("Process $childPid has not exited")
            is RemoteExitState.Exited -> state.code
        }

    @Throws(InterruptedException::class)
    override fun waitFor(): Int =
        try {
            exitFuture.get()
        } catch (execution: ExecutionException) {
            throw IllegalStateException("Remote process $childPid wait failed", execution)
        }

    @Throws(InterruptedException::class)
    override fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean {
        if (exitStateRef.get() is RemoteExitState.Exited) return true
        return try {
            exitFuture.get(timeout, unit)
            true
        } catch (_: TimeoutException) {
            false
        } catch (execution: ExecutionException) {
            throw IllegalStateException("Remote process $childPid wait failed", execution)
        }
    }

    @Throws(TimeoutException::class, InterruptedException::class)
    override fun runAndWait(timeout: Duration): Int {
        require(!timeout.isNegative) { "timeout must not be negative: $timeout" }
        val nanos = SandboxedProcessSupport.saturatedNanos(timeout)
        if (waitFor(nanos, TimeUnit.NANOSECONDS)) {
            return exitValue()
        }
        destroyForcibly()
        waitFor(TIMEOUT_REAP_GRACE_SECONDS, TimeUnit.SECONDS)
        throw TimeoutException("Sealed child process $childPid timed out after $timeout")
    }

    @Throws(TimeoutException::class, InterruptedException::class)
    override fun captureOutput(
        timeout: Duration,
        maxBytes: Int,
    ): CapturedOutput = SandboxedProcessSupport.captureOutput(this, timeout, maxBytes, "Sealed child process")

    override fun close() {
        SandboxedProcessSupport.closeResources(
            closed = closed,
            stdinStream = stdinStream,
            stdoutStream = stdoutStream,
            stderrStream = stderrStream,
            proxyChannel = proxyChannel,
            extraCleanup = ::shutdownCleanerForClose,
        )
    }

    override fun destroy() {
        signalQuietly(force = false)
    }

    override fun destroyForcibly(): Process {
        signalQuietly(force = true)
        return this
    }

    private fun signalQuietly(force: Boolean) {
        try {
            signalSender(handleId, force)
        } catch (_: IOException) {
            // Child or helper channel already exited.
        } catch (_: IllegalStateException) {
            // Spawner channel already closed.
        }
    }

    override fun supportsNormalTermination(): Boolean = true

    override fun onExit(): CompletableFuture<Process> = exitFuture.thenApply { this }

    override fun toHandle(): ProcessHandle =
        ProcessHandle.of(childPid.toLong()).orElseThrow {
            UnsupportedOperationException("ProcessHandle unavailable for exited process $childPid")
        }

    internal fun shutdownCleanerForClose() {
        cleanable.clean()
    }

    private companion object {
        const val TIMEOUT_REAP_GRACE_SECONDS = 2L
    }
}
