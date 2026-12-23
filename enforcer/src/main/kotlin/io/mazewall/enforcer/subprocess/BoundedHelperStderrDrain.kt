package io.mazewall.enforcer.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.close
import io.mazewall.platform.subprocess.PollerRegistration
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.math.min

/**
 * Non-blocking, event-driven stderr collector attached to [SubprocessEpollPoller] for the
 * `SealedProcessSpawner` helper process. Uses zero extra threads and bounds retained output.
 */
internal class BoundedHelperStderrDrain(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val stderrReadFd: OwnedPipeFd,
    private val onClosed: () -> Unit = {},
) : Retireable {
    private val lock = ReentrantLock()
    private val token: Long = poller.allocateToken()
    private val buffer = ByteArray(MAX_RETAINED_BYTES)
    private val closed = AtomicBoolean(false)
    private var size: Int = 0
    private var truncated: Boolean = false

    init {
        poller.register(
            token = token,
            fd = stderrReadFd,
            events = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP,
            registration = PollerRegistration.Pipe(::drainAvailable),
        )
    }

    fun snapshot(): String {
        val acquired = lock.tryLock()
        if (!acquired) return ""
        return try {
            val text = String(buffer, 0, size, StandardCharsets.UTF_8)
            if (truncated) "$text...[truncated]" else text
        } finally {
            lock.unlock()
        }
    }

    override fun retire() {
        if (!closed.compareAndSet(false, true)) return
        val retirement = ResourceRetirement()
        retirement.attempt { poller.unregister(token, stderrReadFd) }
        retirement.attempt {
            if (stderrReadFd.isLiveForIo()) {
                stderrReadFd.close(engine.fileSystem)
            }
        }
        retirement.finish()
        onClosed()
    }

    private fun drainAvailable() {
        if (closed.get() || !stderrReadFd.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val chunk = arena.allocate(READ_CHUNK_BYTES.toLong())
            readLoop(chunk)
        }
    }

    private fun readLoop(chunk: io.mazewall.ffi.memory.ManagedSegment) {
        while (!closed.get() && stderrReadFd.isLiveForIo()) {
            when (val res = engine.memory.read(stderrReadFd, chunk, READ_CHUNK_BYTES.toLong())) {
                is LinuxNative.SyscallResult.Success -> {
                    if (res.value <= 0L) {
                        retire()
                        return
                    }
                    appendBytes(chunk, res.value.toInt())
                }
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    if (res.errno != NativeConstants.EAGAIN) {
                        retire()
                    }
                    return
                }
            }
        }
    }

    private fun appendBytes(
        chunk: io.mazewall.ffi.memory.ManagedSegment,
        count: Int,
    ) {
        if (!lock.tryLock()) return
        try {
            val remaining = MAX_RETAINED_BYTES - size
            if (remaining <= 0) {
                truncated = true
                return
            }
            val copyLen = min(count, remaining)
            for (i in 0 until copyLen) {
                buffer[size + i] = chunk.readByte(i.toLong())
            }
            size += copyLen
            if (copyLen < count) {
                truncated = true
            }
        } finally {
            lock.unlock()
        }
    }

    private companion object {
        const val MAX_RETAINED_BYTES = 8192
        const val READ_CHUNK_BYTES = 1024
    }
}
