package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessPipeInputStream
import dev.mazewall.platform.subprocess.SubprocessPipeOutputStream
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.SubprocessSocketChannel
import dev.mazewall.platform.subprocess.configureNonBlockingFd
import dev.mazewall.platform.subprocess.configureNonBlockingPipeFd
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

/**
 * Loom-safe host client communicating with [SealedSpawnerMain] over a serialized `SOCK_SEQPACKET`
 * channel (`ReentrantLock.tryLock`, plain `write(2)` requests, `recvmsg(MSG_CMSG_CLOEXEC)` replies).
 */
@OptIn(MazewallExperimental::class)
internal class SealedSpawnerClient(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val transport: SealedSpawnerTransport,
    private val helperReaper: SubprocessReaper?,
    private val extraCloseAction: () -> Unit = {},
    private val onClosed: () -> Unit = {},
) : Retireable {
    private val rpcLock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private val poisoned = AtomicBoolean(false)

    val isOpen: Boolean
        get() = !closed.get() && !poisoned.get() && (helperReaper?.isAlive() ?: true)

    @Throws(IOException::class)
    fun sealCatalog(request: SealedSpawnerRequest.SealCatalog): SealedSpawnerResponse.Ready {
        val reply =
            exchange(
                request = request,
                maxFds = 0,
                rejectAnyAncillary = true,
            ) { msg -> SealedSpawnerProtocol.decodeResponse(msg.payload) to msg.descriptors }
        val response = reply.first
        if (response is SealedSpawnerResponse.Error) {
            throw IOException("Failed to seal spawner catalog (${response.code}): ${response.message}")
        }
        check(response is SealedSpawnerResponse.Ready) { "Expected READY response, got $response" }
        return response
    }

    @Throws(IOException::class)
    fun spawn(
        entryId: String,
        slotValues: Map<String, String>,
    ): SandboxedProcess {
        ensureOperational()
        val (response, descriptors) =
            exchange(
                request = SealedSpawnerRequest.Spawn(entryId, slotValues),
                maxFds = SealedSpawnerProtocol.MAX_REPLY_FDS,
                rejectAnyAncillary = false,
            ) { msg -> SealedSpawnerProtocol.decodeResponse(msg.payload) to msg.descriptors }
        if (response is SealedSpawnerResponse.Error) {
            closeGenericDescriptors(descriptors)
            throw toSpawnException(response)
        }
        if (response !is SealedSpawnerResponse.SpawnOk) {
            closeGenericDescriptors(descriptors)
            throw IOException("Unexpected spawner reply to SPAWN: $response")
        }
        return wrapRemoteProcess(response, descriptors)
    }

    fun sendSignal(
        handleId: Long,
        force: Boolean,
    ) {
        if (!isOpen) return
        val (response, _) =
            exchange(
                request = SealedSpawnerRequest.Signal(handleId, force),
                maxFds = 0,
                rejectAnyAncillary = true,
            ) { msg -> SealedSpawnerProtocol.decodeResponse(msg.payload) to msg.descriptors }
        if (response is SealedSpawnerResponse.Error) {
            throw IOException("SIGNAL($handleId) failed (${response.code}): ${response.message}")
        }
    }

    override fun retire() {
        if (!closed.compareAndSet(false, true)) return
        val retirement = ResourceRetirement()
        retirement.attempt { tryGracefulShutdown() }
        retirement.attempt { transport.retire() }
        retirement.attempt { reapHelperQuietly() }
        retirement.attempt { extraCloseAction() }
        retirement.attempt { onClosed() }
        retirement.finish()
    }

    private fun tryGracefulShutdown() {
        if (poisoned.get()) return
        if (!rpcLock.tryLock(CLOSE_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)) return
        try {
            if (helperReaper == null || helperReaper.isAlive()) {
                transport.writeRequest(SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown))
                val _ = transport.recvPacket(SealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds = 0, rejectAnyAncillary = true)
            }
        } catch (_: IOException) {
            // Transport closing immediately afterwards will reap the helper regardless.
        } finally {
            rpcLock.unlock()
        }
    }

    private fun reapHelperQuietly() {
        val reaper = helperReaper ?: return
        if (reaper.isAlive()) {
            val exited =
                try {
                    reaper.waitFor(HELPER_EXIT_WAIT_SECONDS, TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    false
                }
            if (!exited) {
                reaper.destroyForcibly()
                try {
                    val _ = reaper.waitFor(HELPER_KILL_WAIT_SECONDS, TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }
    }

    private fun <T> exchange(
        request: SealedSpawnerRequest,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
        decode: (dev.mazewall.ffi.networking.SeqpacketMessage) -> T,
    ): T {
        ensureOperational()
        val encoded = SealedSpawnerProtocol.encodeRequest(request)
        acquireRpcLock()
        try {
            ensureOperational()
            var receivedDescriptors: List<OwnedGenericFd> = emptyList()
            return ResourceRetirement.runWithFailureRollback(
                action = {
                    transport.writeRequest(encoded)
                    val reply =
                        transport.recvPacket(SealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds, rejectAnyAncillary)
                            ?: throw IOException("SealedProcessSpawner helper closed control channel unexpectedly")
                    receivedDescriptors = reply.descriptors
                    decode(reply)
                },
                rollback = { _ ->
                    attempt { closeGenericDescriptors(receivedDescriptors) }
                    attempt { poisonFailClosed() }
                },
            )
        } finally {
            rpcLock.unlock()
        }
    }

    private fun acquireRpcLock() {
        val acquired =
            try {
                rpcLock.tryLock(RPC_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                val ioInterrupted = InterruptedIOException("Interrupted waiting for SealedProcessSpawner RPC lock")
                ioInterrupted.initCause(interrupted)
                throw ioInterrupted
            }
        if (!acquired) {
            throw IOException("Timed out acquiring SealedProcessSpawner RPC lock after ${RPC_LOCK_TIMEOUT_SECONDS}s")
        }
    }

    private fun poisonFailClosed() {
        poisoned.set(true)
        try {
            transport.retire()
        } catch (_: IOException) {
            // Transport close failure on poison does not unblock the poisoned client.
        }
    }

    private fun ensureOperational() {
        check(!closed.get() && !poisoned.get()) { "SealedProcessSpawner is closed or poisoned" }
        if (helperReaper != null && !helperReaper.isAlive()) {
            throw IOException("SealedProcessSpawner helper process has terminated")
        }
    }

    private fun terminateOrphanedChild(handleId: Long) {
        try {
            sendSignal(handleId, force = true)
        } catch (_: IOException) {
            poisonFailClosed()
        } catch (_: IllegalStateException) {
            poisonFailClosed()
        }
    }

    private fun wrapRemoteProcess(
        reply: SealedSpawnerResponse.SpawnOk,
        descriptors: List<OwnedGenericFd>,
    ): SandboxedProcess {
        val mask = reply.fdMask
        val expectedCount = countExpectedFds(mask)
        if ((mask and SealedSpawnerProtocol.FD_MASK_EXIT) == 0 || descriptors.size != expectedCount) {
            val cleanup = ResourceRetirement()
            cleanup.record(IOException("Malformed SpawnOk descriptor mask ($mask) for ${descriptors.size} received FDs"))
            cleanup.attempt { closeGenericDescriptors(descriptors) }
            cleanup.attempt { terminateOrphanedChild(reply.handleId) }
            cleanup.attempt { poisonFailClosed() }
            throw checkNotNull(cleanup.finishFailure())
        }
        var cursor = 0
        var stdinStream: OutputStream = OutputStream.nullOutputStream()
        var stdoutStream: InputStream = InputStream.nullInputStream()
        var stderrStream: InputStream = InputStream.nullInputStream()
        var proxyChannel: RealSubprocessChannel? = null
        return ResourceRetirement.runWithFailureRollback(
            action = {
                if ((mask and SealedSpawnerProtocol.FD_MASK_STDIN) != 0) {
                    val pipe = adoptNonBlockingPipe(descriptors[cursor++])
                    stdinStream = SubprocessPipeOutputStream(engine, poller, pipe)
                }
                if ((mask and SealedSpawnerProtocol.FD_MASK_STDOUT) != 0) {
                    val pipe = adoptNonBlockingPipe(descriptors[cursor++])
                    stdoutStream = SubprocessPipeInputStream(engine, poller, pipe)
                }
                if ((mask and SealedSpawnerProtocol.FD_MASK_STDERR) != 0) {
                    val pipe = adoptNonBlockingPipe(descriptors[cursor++])
                    stderrStream = SubprocessPipeInputStream(engine, poller, pipe)
                }
                if ((mask and SealedSpawnerProtocol.FD_MASK_PROXY) != 0) {
                    val sock = FileDescriptor.withRole(descriptors[cursor++], FileDescriptorRole.UnixSocket)
                    configureNonBlockingFd(engine, sock)
                    proxyChannel = RealSubprocessChannel(SubprocessSocketChannel(engine, poller, sock))
                }
                val exitReadFd = adoptNonBlockingPipe(descriptors[cursor])
                RemoteSandboxedProcess(
                    handleId = reply.handleId,
                    childPid = reply.childPid,
                    stdinStream = stdinStream,
                    stdoutStream = stdoutStream,
                    stderrStream = stderrStream,
                    proxyChannel = proxyChannel,
                    exitReadFd = exitReadFd,
                    engine = engine,
                    poller = poller,
                    signalSender = ::sendSignal,
                )
            },
            rollback = { _ ->
                attempt { closeGenericDescriptors(descriptors) }
                attempt { terminateOrphanedChild(reply.handleId) }
            },
        )
    }

    private fun adoptNonBlockingPipe(genericFd: OwnedGenericFd): OwnedPipeFd {
        val pipe = FileDescriptor.withRole(genericFd, FileDescriptorRole.Pipe)
        configureNonBlockingPipeFd(engine, pipe)
        return pipe
    }

    private fun countExpectedFds(mask: Int): Int {
        var count = 0
        val bits =
            intArrayOf(
                SealedSpawnerProtocol.FD_MASK_STDIN,
                SealedSpawnerProtocol.FD_MASK_STDOUT,
                SealedSpawnerProtocol.FD_MASK_STDERR,
                SealedSpawnerProtocol.FD_MASK_PROXY,
                SealedSpawnerProtocol.FD_MASK_EXIT,
            )
        for (bit in bits) {
            if ((mask and bit) != 0) count++
        }
        return count
    }

    private fun closeGenericDescriptors(descriptors: List<OwnedGenericFd>) {
        val actions =
            descriptors.map { fd ->
                {
                    if (fd.isLiveForIo()) fd.close(engine.fileSystem)
                }
            }
        SubprocessLauncher.runAllCleanups(actions)
    }

    private fun toSpawnException(error: SealedSpawnerResponse.Error): RuntimeException =
        when (error.code) {
            SpawnerErrorCode.UNKNOWN_ENTRY,
            SpawnerErrorCode.INVALID_ARGUMENT,
            -> IllegalArgumentException(error.message)
            SpawnerErrorCode.CAPACITY_EXCEEDED,
            SpawnerErrorCode.INVALID_STATE,
            SpawnerErrorCode.INTEGRITY_FAILURE,
            SpawnerErrorCode.UNKNOWN_HANDLE,
            -> IllegalStateException("${error.code}: ${error.message}")
            SpawnerErrorCode.SPAWN_FAILED -> throw IOException(error.message)
        }

    private companion object {
        const val RPC_LOCK_TIMEOUT_SECONDS = 30L
        const val CLOSE_LOCK_TIMEOUT_SECONDS = 2L
        const val HELPER_EXIT_WAIT_SECONDS = 5L
        const val HELPER_KILL_WAIT_SECONDS = 2L
    }
}
