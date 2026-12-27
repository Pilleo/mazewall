package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.syscall.ErrnoMapping
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

@MazewallInternal
public sealed interface ChildStdio {
    public data object DevNull : ChildStdio

    public data object Pipe : ChildStdio

    public data class RedirectFile(
        val path: String,
    ) : ChildStdio
}

@MazewallInternal
public data class InheritedChildLaunchSpec(
    val executablePath: String,
    val argv: List<String>,
    val envp: List<String> = InheritedFdChildProcess.defaultScrubbedEnv(),
    val workingDir: String = "/",
    val stdin: ChildStdio = ChildStdio.DevNull,
    val stdout: ChildStdio = ChildStdio.DevNull,
    val stderr: ChildStdio = ChildStdio.DevNull,
) {
    init {
        require(executablePath.isNotEmpty()) { "executablePath must not be empty" }
        require(argv.isNotEmpty()) { "argv must include argv[0]" }
    }
}

@MazewallInternal
public class NativePipeInputStream internal constructor(
    private val engine: NativeEngine,
    private val fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) : InputStream() {
    private val closed = AtomicBoolean(false)

    override fun read(): Int {
        val single = ByteArray(1)
        val read = read(single, 0, 1)
        return if (read < 0) -1 else single[0].toInt() and BYTE_MASK
    }

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        checkFromIndexSize(off, len, b.size)
        if (len == 0) return 0
        if (closed.get()) return -1
        return NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(len.toLong())
            val count = readRetryEintr(buf, len.toLong())
            if (count <= 0L) {
                -1
            } else {
                ManagedSegment.copy(buf, 0L, b, off, count.toInt())
                count.toInt()
            }
        }
    }

    private fun readRetryEintr(
        buf: ManagedSegment,
        len: Long,
    ): Long {
        while (true) {
            when (val res = engine.memory.read(fd, buf, len)) {
                is LinuxNative.SyscallResult.Success -> return res.value
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    if (closed.get() && res.errno == NativeConstants.EBADF) return 0L
                    val symbol = ErrnoMapping.getSymbolicName(res.errno)?.let { " ($it)" }.orEmpty()
                    throw IOException("pipe read failed: errno=${res.errno}$symbol")
                }
            }
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true) && fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }

    private companion object {
        const val BYTE_MASK = 0xFF
    }
}

@MazewallInternal
public class NativePipeOutputStream internal constructor(
    private val engine: NativeEngine,
    private val fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) : OutputStream() {
    private val closed = AtomicBoolean(false)

    override fun write(b: Int) {
        write(byteArrayOf(b.toByte()), 0, 1)
    }

    override fun write(
        b: ByteArray,
        off: Int,
        len: Int,
    ) {
        checkFromIndexSize(off, len, b.size)
        if (len == 0) return
        if (closed.get()) throw IOException("pipe output stream is closed")
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(len.toLong())
            ManagedSegment.copy(b, off, buf, 0L, len)
            var offset = 0L
            val total = len.toLong()
            while (offset < total) {
                val slice = if (offset == 0L) buf else buf.asSlice(offset, total - offset)
                val written = writeRetryEintr(slice, total - offset)
                if (written <= 0L) {
                    throw IOException("pipe write returned $written")
                }
                offset += written
            }
        }
    }

    private fun writeRetryEintr(
        buf: ManagedSegment,
        len: Long,
    ): Long {
        while (true) {
            when (val res = engine.memory.write(fd, buf, len)) {
                is LinuxNative.SyscallResult.Success -> return res.value
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    val symbol = ErrnoMapping.getSymbolicName(res.errno)?.let { " ($it)" }.orEmpty()
                    throw IOException("pipe write failed: errno=${res.errno}$symbol")
                }
            }
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true) && fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }
}

private fun checkFromIndexSize(
    off: Int,
    len: Int,
    size: Int,
) {
    if (off < 0 || len < 0 || off > size - len) {
        throw IndexOutOfBoundsException("offset=$off length=$len size=$size")
    }
}

/**
 * Pure-Java `posix_spawn` child handle with an inherited FD 3 `AF_UNIX` control socket,
 * optional stdio pipes, and a `pidfd_open` + `epoll` + `waitid` [SubprocessReaper].
 */
@MazewallInternal
public class NativeChildHandle internal constructor(
    private val engine: NativeEngine,
    public val pid: Int,
    public val controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    public val stdinStream: NativePipeOutputStream?,
    public val stdoutStream: NativePipeInputStream?,
    public val stderrStream: NativePipeInputStream?,
    public val reaper: SubprocessReaper,
) : Retireable {
    public fun isAlive(): Boolean = reaper.isAlive()

    public fun exitValue(): Int = reaper.exitValue()

    public fun signalTerminate() {
        reaper.destroy()
    }

    public fun signalKill() {
        reaper.destroyForcibly()
    }

    @Throws(InterruptedException::class)
    public fun awaitExit(): Int = reaper.waitFor()

    @Throws(InterruptedException::class)
    public fun awaitExit(timeoutMillis: Long): Int? {
        if (!reaper.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
            return null
        }
        return reaper.exitValue()
    }

    public fun closeControlSocket() {
        if (controlSocket.isLiveForIo()) {
            controlSocket.close(engine.fileSystem)
        }
    }

    public fun closeAllStreams() {
        val retirement = ResourceRetirement()
        retirement.attempt { stdinStream?.close() }
        retirement.attempt { stdoutStream?.close() }
        retirement.attempt { stderrStream?.close() }
        retirement.attempt { closeControlSocket() }
        retirement.finish()
    }

    override fun retire() {
        closeAllStreams()
    }
}

/**
 * Launches helper subprocesses with an inherited `AF_UNIX` socket at FD 3 using pure-Java FFM
 * `posix_spawn(3)` and `pidfd_open` + `epoll` + `waitid` reaping (zero `ProcessBuilder`).
 */
@MazewallInternal
public object InheritedFdChildProcess {
    public const val INHERITED_FD: Int = 3
    public const val MIN_UNRESERVED_FD: Int = 4

    private const val STDIN_FD = 0
    private const val STDOUT_FD = 1
    private const val STDERR_TARGET_FD = 2
    private const val DEV_NULL_PATH = "/dev/null"
    private const val REDIRECT_FILE_MODE = 384

    public fun defaultScrubbedEnv(): List<String> = listOf("PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8")

    public fun spawnSeqpacket(
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        spec: InheritedChildLaunchSpec,
    ): NativeChildHandle {
        val (parentSock, childSock) = SeqpacketSocket.createPair(engine)
        return spawnWithSocketPair(engine, poller, spec, parentSock, childSock)
    }

    public fun spawnStream(
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        spec: InheritedChildLaunchSpec,
    ): NativeChildHandle {
        val (parentSock, childSock) = SeqpacketSocket.createStreamPair(engine)
        return spawnWithSocketPair(engine, poller, spec, parentSock, childSock)
    }

    private fun spawnWithSocketPair(
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        spec: InheritedChildLaunchSpec,
        parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        childSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): NativeChildHandle {
        val childOwned = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val bindings = mutableListOf<Dup2Binding>()
        var parentStdin: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>? = null
        var parentStdout: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>? = null
        var parentStderr: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>? = null

        val childPid =
            ResourceRetirement.runWithRollback(
                action = {
                    parentStdin = bindInput(engine, spec.stdin, childOwned, bindings)
                    parentStdout = bindOutput(engine, spec.stdout, STDOUT_FD, childOwned, bindings)
                    parentStderr = bindOutput(engine, spec.stderr, STDERR_TARGET_FD, childOwned, bindings)
                    val normalizedChildSock = normalizeChildStdioFd(engine, childSock, FileDescriptorRole.UnixSocket, MIN_UNRESERVED_FD)
                    childOwned.add(normalizedChildSock)
                    bindings.add(Dup2Binding(normalizedChildSock.value, INHERITED_FD))

                    val closeStrategy =
                        if (engine.subprocess.spawnCapabilities().hasAddCloseFromNp) {
                            ChildCloseStrategy.CloseFrom(MIN_UNRESERVED_FD)
                        } else {
                            ChildCloseStrategy.CloseRangeUnshare(MIN_UNRESERVED_FD)
                        }
                    val plan = SubprocessFileActionsPlan(spec.workingDir, bindings, closeStrategy, MIN_UNRESERVED_FD)
                    try {
                        SubprocessSpawnHelper.spawn(engine, spec.executablePath, spec.argv, spec.envp, plan)
                    } finally {
                        closeQuietly(engine, childOwned)
                    }
                },
                rollback = {
                    closeQuietly(engine, listOfNotNull(parentSock, parentStdin, parentStdout, parentStderr) + childOwned)
                    if (childSock.isLiveForIo() && childSock !in childOwned) {
                        closeQuietly(engine, listOf(childSock))
                    }
                },
            )

        val reaper =
            ResourceRetirement.runWithFailureRollback(
                // SupervisorDaemonConfined BPF-denies pidfd_send_signal(2) while allowing kill(2) on non-host child PIDs.
                action = { SubprocessReaper.attach(engine, poller, childPid, useKillForDirectSignal = true) },
                rollback = {
                    attempt { val _ = engine.process.kill(childPid, NativeConstants.SIGKILL) }
                    attempt { ProcessHandle.of(childPid.toLong()).ifPresent { it.destroyForcibly() } }
                    attempt { reapChildBestEffort(engine, childPid) }
                    attempt { closeQuietly(engine, listOfNotNull(parentSock, parentStdin, parentStdout, parentStderr)) }
                },
            )
        return NativeChildHandle(
            engine = engine,
            pid = childPid,
            controlSocket = parentSock,
            stdinStream =
                parentStdin?.let {
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Stream ownership transfers to NativeChildHandle.closeAllStreams().
                    @Suppress("MissingUseCall")
                    NativePipeOutputStream(engine, it)
                },
            stdoutStream =
                parentStdout?.let {
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Stream ownership transfers to NativeChildHandle.closeAllStreams().
                    @Suppress("MissingUseCall")
                    NativePipeInputStream(engine, it)
                },
            stderrStream =
                parentStderr?.let {
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Stream ownership transfers to NativeChildHandle.closeAllStreams().
                    @Suppress("MissingUseCall")
                    NativePipeInputStream(engine, it)
                },
            reaper = reaper,
        )
    }

    private fun bindInput(
        engine: NativeEngine,
        mode: ChildStdio,
        childOwned: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
        bindings: MutableList<Dup2Binding>,
    ): FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>? =
        when (mode) {
            ChildStdio.DevNull -> {
                bindDevNull(engine, STDIN_FD, NativeConstants.O_RDONLY, childOwned, bindings)
                null
            }
            ChildStdio.Pipe -> {
                val (readEnd, writeEnd) = createPipe(engine, "stdin")
                val normalizedRead =
                    ResourceRetirement.runWithRollback(
                        action = { normalizeChildStdioFd(engine, readEnd, FileDescriptorRole.Pipe, MIN_UNRESERVED_FD) },
                        rollback = { closeQuietly(engine, listOf(writeEnd)) },
                    )
                childOwned.add(normalizedRead)
                bindings.add(Dup2Binding(normalizedRead.value, STDIN_FD))
                writeEnd
            }
            is ChildStdio.RedirectFile -> throw IllegalArgumentException("RedirectFile is only supported for output streams")
        }

    private fun bindOutput(
        engine: NativeEngine,
        mode: ChildStdio,
        targetFd: Int,
        childOwned: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
        bindings: MutableList<Dup2Binding>,
    ): FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>? =
        when (mode) {
            ChildStdio.DevNull -> {
                bindDevNull(engine, targetFd, NativeConstants.O_WRONLY, childOwned, bindings)
                null
            }
            ChildStdio.Pipe -> {
                val (readEnd, writeEnd) = createPipe(engine, "fd$targetFd")
                val normalizedWrite =
                    ResourceRetirement.runWithRollback(
                        action = { normalizeChildStdioFd(engine, writeEnd, FileDescriptorRole.Pipe, MIN_UNRESERVED_FD) },
                        rollback = { closeQuietly(engine, listOf(readEnd)) },
                    )
                childOwned.add(normalizedWrite)
                bindings.add(Dup2Binding(normalizedWrite.value, targetFd))
                readEnd
            }
            is ChildStdio.RedirectFile -> {
                val flags =
                    OpenFlags(
                        NativeConstants.O_WRONLY or
                            NativeConstants.O_CREAT or
                            NativeConstants.O_TRUNC or
                            NativeConstants.O_CLOEXEC,
                    )
                val fileFd =
                    NativeArena.ofConfined().use { arena ->
                        engine.fileSystem
                            .open(arena.allocateFrom(mode.path), flags, REDIRECT_FILE_MODE)
                            .getFdOrThrow("open(${mode.path})", FileDescriptorRole.Generic)
                    }
                val normalized = normalizeChildStdioFd(engine, fileFd, FileDescriptorRole.Generic, MIN_UNRESERVED_FD)
                childOwned.add(normalized)
                bindings.add(Dup2Binding(normalized.value, targetFd))
                null
            }
        }

    private fun bindDevNull(
        engine: NativeEngine,
        targetFd: Int,
        modeFlag: Int,
        childOwned: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
        bindings: MutableList<Dup2Binding>,
    ) {
        val nullFd =
            NativeArena.ofConfined().use { arena ->
                engine.fileSystem
                    .open(arena.allocateFrom(DEV_NULL_PATH), OpenFlags(modeFlag or NativeConstants.O_CLOEXEC), 0)
                    .getFdOrThrow("open(/dev/null)", FileDescriptorRole.Generic)
            }
        val normalized = normalizeChildStdioFd(engine, nullFd, FileDescriptorRole.Generic, MIN_UNRESERVED_FD)
        childOwned.add(normalized)
        bindings.add(Dup2Binding(normalized.value, targetFd))
    }

    private fun createPipe(
        engine: NativeEngine,
        label: String,
    ): Pair<FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>> =
        NativeArena.ofConfined().use { arena ->
            val pipeFds = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
            engine.subprocess
                .pipe2(pipeFds, NativeConstants.O_CLOEXEC)
                .getFdPairOrThrow("pipe2($label)", FileDescriptorRole.Pipe)
        }

    private fun reapChildBestEffort(
        engine: NativeEngine,
        childPid: Int,
    ) {
        val pidfdRes = engine.process.pidfdOpen(
            io.mazewall.platform.lifecycle
                .Pid(childPid),
            0,
        )
        val pidfd =
            when (pidfdRes) {
                is LinuxNative.SyscallResult.Success -> pidfdRes.takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
                is LinuxNative.SyscallResult.Error -> return
            }
        try {
            pollWaitidUntilReaped(engine, pidfd)
        } finally {
            closeQuietly(engine, listOf(pidfd))
        }
    }

    private fun pollWaitidUntilReaped(
        engine: NativeEngine,
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    ) {
        val deadlineNanos = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS
            .toNanos(REAP_ROLLBACK_TIMEOUT_SECONDS)
        NativeArena.ofConfined().use { arena ->
            val siginfo = io.mazewall.ffi.memory.SigInfoSegment
                .allocate(arena)
            val options = NativeConstants.WEXITED or NativeConstants.WNOHANG
            while (System.nanoTime() < deadlineNanos) {
                val res = engine.subprocess.waitidPidfd(pidfd, siginfo.managed, options)
                val done =
                    when (res) {
                        is LinuxNative.SyscallResult.Success -> siginfo.getSiPid() != 0
                        is LinuxNative.SyscallResult.Error -> res.errno != NativeConstants.EINTR
                    }
                if (done) return
                Thread.onSpinWait()
            }
        }
    }

    private const val REAP_ROLLBACK_TIMEOUT_SECONDS = 2L

    private fun closeQuietly(
        engine: NativeEngine,
        fds: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    ) {
        for (fd in fds) {
            if (fd.isLiveForIo()) {
                try {
                    fd.close(engine.fileSystem)
                } catch (_: IOException) {
                    // Best-effort cleanup of already-failing spawn descriptors.
                }
            }
        }
    }
}
