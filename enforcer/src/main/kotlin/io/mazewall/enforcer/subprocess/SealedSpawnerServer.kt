@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.MazewallException
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.subprocess.configureNonBlockingPipeFd
import io.mazewall.seccomp.ProtectedProcessTarget
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

internal interface HelperChildSpawner {
    fun spawn(
        spec: ProcessSandboxSpec,
        hostTarget: ProtectedProcessTarget,
        helperTarget: ProtectedProcessTarget,
        denyChildProcessFork: Boolean,
    ): HelperSpawnedChild
}

internal interface SealedHelperBootstrap {
    fun initializeCeiling(
        sealRequest: SealedSpawnerRequest.SealCatalog,
        helperTarget: ProtectedProcessTarget,
    ): InitializedHelperCeiling
}

internal data class InitializedHelperCeiling(
    val hostPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    val landlockAbi: Int,
)

private sealed interface HelperLifecyclePhase {
    data object Init : HelperLifecyclePhase

    data class Serving(
        val hostTarget: ProtectedProcessTarget,
        val hostPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
        val maxConcurrentChildren: Int,
        val catalog: Map<String, WireCatalogEntry>,
    ) : HelperLifecyclePhase

    data object Closed : HelperLifecyclePhase
}

private data class ActiveHelperChild(
    val handleId: Long,
    val spawned: HelperSpawnedChild,
    val exitWriteFd: OwnedPipeFd,
    val deadlineNanos: Long,
)

/**
 * Pure-protocol / state-machine core for [SealedSpawnerMain].
 *
 * Enforces an irreversible `INIT -> SERVING -> CLOSED` latch on `SEAL_CATALOG`, validates every
 * typed `ArgSlot` and file identity pre-spawn, caps `maxConcurrentChildren`, enforces per-entry
 * `maxDuration`, and pipes child exit status back to the host via a dedicated `exitPipe`.
 */
@OptIn(MazewallExperimental::class)
internal class SealedSpawnerServer(
    private val engine: NativeEngine,
    private val transport: SealedSpawnerTransport,
    private val bootstrap: SealedHelperBootstrap,
    private val childSpawner: HelperChildSpawner,
    private val helperTarget: ProtectedProcessTarget,
    private val clockNanos: () -> Long = System::nanoTime,
    private val skipIdentityRecheckForTests: Boolean = false,
) {
    private val activeChildren = ConcurrentHashMap<Long, ActiveHelperChild>()
    private val nextHandleId = AtomicLong(1L)
    private var phase: HelperLifecyclePhase = HelperLifecyclePhase.Init

    fun hostPidFileDescriptor(): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>? = (phase as? HelperLifecyclePhase.Serving)?.hostPidfd

    fun performInitialSeal(): Boolean {
        val msg = transport.recvPacket(SealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds = 0, rejectAnyAncillary = true)
            ?: return false
        val request = SealedSpawnerProtocol.decodeRequest(msg.payload)
        if (request !is SealedSpawnerRequest.SealCatalog) {
            sendError(SpawnerErrorCode.INVALID_STATE, "Expected SEAL_CATALOG as first request")
            closeAllActiveAndMarkClosed()
            return false
        }
        val initialized = bootstrap.initializeCeiling(request, helperTarget)
        phase =
            HelperLifecyclePhase.Serving(
                hostTarget = ProtectedProcessTarget(request.hostPid, request.hostPgid),
                hostPidfd = initialized.hostPidfd,
                maxConcurrentChildren = request.maxConcurrentChildren,
                catalog = request.entries.associateBy { it.entryId },
            )
        val ready = SealedSpawnerResponse.Ready(helperTarget.tgid, helperTarget.pgid, initialized.landlockAbi)
        transport.sendReply(SealedSpawnerProtocol.encodeResponse(ready))
        return true
    }

    fun processNextControlPacket(): Boolean {
        val msg =
            transport.recvPacket(SealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds = 0, rejectAnyAncillary = true)
                ?: return false
        val request = SealedSpawnerProtocol.decodeRequest(msg.payload)
        return handleRequest(request)
    }

    internal fun handleRequest(request: SealedSpawnerRequest): Boolean {
        val serving = phase as? HelperLifecyclePhase.Serving
        if (serving == null) {
            sendError(SpawnerErrorCode.INVALID_STATE, "Helper is not in SERVING state")
            return false
        }
        return when (request) {
            is SealedSpawnerRequest.SealCatalog -> {
                sendError(SpawnerErrorCode.INVALID_STATE, "Catalog already sealed; duplicate SEAL_CATALOG rejected")
                closeAllActiveAndMarkClosed()
                false
            }
            is SealedSpawnerRequest.Spawn -> {
                handleSpawn(serving, request)
                true
            }
            is SealedSpawnerRequest.Signal -> {
                handleSignal(request)
                true
            }
            SealedSpawnerRequest.Shutdown -> {
                transport.sendReply(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack))
                closeAllActiveAndMarkClosed()
                false
            }
        }
    }

    fun enforceDeadlinesAndNextTimeoutMs(defaultTimeoutMs: Int): Int {
        if (activeChildren.isEmpty()) return defaultTimeoutMs
        val now = clockNanos()
        var earliestRemainingMs = defaultTimeoutMs.toLong()
        for (active in activeChildren.values) {
            val remainingNanos = active.deadlineNanos - now
            if (remainingNanos <= 0L) {
                active.spawned.reaper.destroyForcibly()
            } else {
                val remainingMs = ((remainingNanos - 1L) / NANOS_PER_MILLI) + 1L
                earliestRemainingMs = minOf(earliestRemainingMs, remainingMs)
            }
        }
        return earliestRemainingMs.coerceIn(1L, defaultTimeoutMs.toLong()).toInt()
    }

    fun closeAllActiveAndMarkClosed() {
        val prior = phase
        phase = HelperLifecyclePhase.Closed
        val ids = activeChildren.keys.toList()
        for (id in ids) {
            val child = activeChildren[id] ?: continue
            child.spawned.reaper.destroyForcibly()
            finishActiveChild(id, SYNTHETIC_TERMINATED_EXIT)
        }
        if (prior is HelperLifecyclePhase.Serving && prior.hostPidfd.isLiveForIo()) {
            prior.hostPidfd.close(engine.fileSystem)
        }
    }

    private fun handleSpawn(
        serving: HelperLifecyclePhase.Serving,
        request: SealedSpawnerRequest.Spawn,
    ) {
        val entry = serving.catalog[request.entryId]
        if (entry == null) {
            sendError(SpawnerErrorCode.UNKNOWN_ENTRY, "Unknown sealed catalog entry '${request.entryId}'")
            return
        }
        if (activeChildren.size >= serving.maxConcurrentChildren) {
            sendError(SpawnerErrorCode.CAPACITY_EXCEEDED, "Active child limit (${serving.maxConcurrentChildren}) reached")
            return
        }
        val resolvedArgs = validateEntryAndArgs(entry, request) ?: return
        launchAndSendChild(serving, entry, resolvedArgs)
    }

    private fun validateEntryAndArgs(
        entry: WireCatalogEntry,
        request: SealedSpawnerRequest.Spawn,
    ): List<String>? =
        try {
            if (!skipIdentityRecheckForTests) {
                ImmutablePathVerifier.verifyFileIdentityUnchanged(Path.of(entry.executable), entry.executableIdentity)
                entry.extraExecutables.forEach { (path, id) ->
                    ImmutablePathVerifier.verifyFileIdentityUnchanged(Path.of(path), id)
                }
            }
            SealedSpawnerArgValidator.resolveArgvInHelper(entry.segments, request.slotValues, engine)
        } catch (integrity: IllegalStateException) {
            sendError(SpawnerErrorCode.INTEGRITY_FAILURE, integrity.message ?: "Binary integrity failure")
            null
        } catch (integrity: MazewallException) {
            sendError(SpawnerErrorCode.INTEGRITY_FAILURE, integrity.message ?: "Binary integrity failure")
            null
        } catch (integrityIo: IOException) {
            sendError(SpawnerErrorCode.INTEGRITY_FAILURE, integrityIo.message ?: "Binary I/O integrity failure")
            null
        } catch (invalid: IllegalArgumentException) {
            sendError(SpawnerErrorCode.INVALID_ARGUMENT, invalid.message ?: "Invalid slot value")
            null
        }

    private fun launchAndSendChild(
        serving: HelperLifecyclePhase.Serving,
        entry: WireCatalogEntry,
        resolvedArgs: List<String>,
    ) {
        val (exitReadFd, exitWriteFd) = createExitPipe()
        val spec = entry.toSpawnSpec(resolvedArgs)
        val spawned =
            try {
                ResourceRetirement.runWithRollback(
                    action = {
                        childSpawner.spawn(
                            spec = spec,
                            hostTarget = serving.hostTarget,
                            helperTarget = helperTarget,
                            denyChildProcessFork = entry.denyChildProcessFork,
                        )
                    },
                    rollback = { SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(exitReadFd, exitWriteFd)) },
                )
            } catch (failure: IOException) {
                sendError(SpawnerErrorCode.SPAWN_FAILED, failure.message ?: "Subprocess spawn failed")
                return
            } catch (failure: MazewallException) {
                sendError(SpawnerErrorCode.SPAWN_FAILED, failure.message ?: "Subprocess spawn failed")
                return
            } catch (illegalState: IllegalStateException) {
                sendError(SpawnerErrorCode.SPAWN_FAILED, illegalState.message ?: "Subprocess spawn state error")
                return
            }
        registerAndReply(entry, spawned, exitReadFd, exitWriteFd)
    }

    private fun registerAndReply(
        entry: WireCatalogEntry,
        spawned: HelperSpawnedChild,
        exitReadFd: OwnedPipeFd,
        exitWriteFd: OwnedPipeFd,
    ) {
        val handleId = nextHandleId.getAndIncrement()
        val safeDurationMillis = validateSealedSpawnerDurationMillis(entry.maxDurationMillis)
        val deadlineNanos = clockNanos() + safeDurationMillis * NANOS_PER_MILLI
        activeChildren[handleId] = ActiveHelperChild(handleId, spawned, exitWriteFd, deadlineNanos)
        spawned.reaper.onExitFuture().thenAccept { code -> finishActiveChild(handleId, code) }

        val descriptors = ArrayList<FileDescriptor<*, FdState.Open, FdOwnership>>(SealedSpawnerProtocol.MAX_REPLY_FDS)
        var mask = SealedSpawnerProtocol.FD_MASK_EXIT
        spawned.parentStdinFd?.let {
            mask = mask or SealedSpawnerProtocol.FD_MASK_STDIN
            descriptors.add(it)
        }
        spawned.parentStdoutFd?.let {
            mask = mask or SealedSpawnerProtocol.FD_MASK_STDOUT
            descriptors.add(it)
        }
        spawned.parentStderrFd?.let {
            mask = mask or SealedSpawnerProtocol.FD_MASK_STDERR
            descriptors.add(it)
        }
        spawned.parentProxyFd?.let {
            mask = mask or SealedSpawnerProtocol.FD_MASK_PROXY
            descriptors.add(it)
        }
        descriptors.add(exitReadFd)

        val reply = SealedSpawnerResponse.SpawnOk(handleId, spawned.childPid, mask)
        ResourceRetirement.runWithCleanup(
            action = {
                ResourceRetirement.runWithFailureRollback(
                    action = {
                        transport.sendReply(SealedSpawnerProtocol.encodeResponse(reply), descriptors)
                    },
                    rollback = { _ ->
                        attempt { spawned.reaper.destroyForcibly() }
                        attempt { finishActiveChild(handleId, SYNTHETIC_TERMINATED_EXIT) }
                    },
                )
            },
            cleanup = {
                attempt { closeTransferredOwnedFds(spawned, exitReadFd) }
            },
        )
    }

    private fun closeTransferredOwnedFds(
        spawned: HelperSpawnedChild,
        exitReadFd: OwnedPipeFd,
    ) {
        val toClose =
            listOfNotNull(
                spawned.parentStdinFd,
                spawned.parentStdoutFd,
                spawned.parentStderrFd,
                spawned.parentProxyFd,
                exitReadFd,
            )
        SubprocessLauncher.closeDescriptorsQuietly(engine, toClose)
    }

    private fun finishActiveChild(
        handleId: Long,
        exitCode: Int,
    ) {
        val active = activeChildren.remove(handleId) ?: return
        val writeFd = active.exitWriteFd
        try {
            if (writeFd.isLiveForIo()) {
                writeExitCode(writeFd, exitCode)
            }
        } finally {
            if (writeFd.isLiveForIo()) {
                writeFd.close(engine.fileSystem)
            }
        }
    }

    private fun writeExitCode(
        writeFd: OwnedPipeFd,
        exitCode: Int,
    ) {
        // Use explicit try/finally instead of inline `.use {}` (which emits `catch (Throwable)` bytecode flagged by GenericExceptionCatchArchitectureTest).
        // SUPPRESSION-RATIONALE: [ownership-transfer] Closed unconditionally in the try/finally immediately below.
        @Suppress("MissingUseCall")
        val arena = NativeArena.ofConfined()
        try {
            val total = Int.SIZE_BYTES.toLong()
            val buf = arena.allocate(total)
            buf.writeInt(0L, exitCode)
            var written = 0L
            while (written < total) {
                val remaining = total - written
                when (val result = engine.memory.write(writeFd, buf.asSlice(written, remaining), remaining)) {
                    is LinuxNative.SyscallResult.Success -> {
                        if (result.value <= 0L) return
                        written += result.value
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno != NativeConstants.EINTR) return
                    }
                }
            }
        } finally {
            arena.close()
        }
    }

    private fun handleSignal(request: SealedSpawnerRequest.Signal) {
        val active = activeChildren[request.handleId]
        if (active == null) {
            transport.sendReply(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack))
            return
        }
        if (request.force) {
            active.spawned.reaper.destroyForcibly()
        } else {
            active.spawned.reaper.destroy()
        }
        transport.sendReply(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack))
    }

    private fun createExitPipe(): Pair<OwnedPipeFd, OwnedPipeFd> {
        val (readEnd, writeEnd) =
            NativeArena.ofConfined().use { arena ->
                val pipeFds = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
                engine.subprocess
                    .pipe2(pipeFds, NativeConstants.O_CLOEXEC)
                    .getFdPairOrThrow("pipe2(exit)", FileDescriptorRole.Pipe)
            }
        ResourceRetirement.runWithRollback(
            action = { configureNonBlockingPipeFd(engine, writeEnd) },
            rollback = { SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(readEnd, writeEnd)) },
        )
        return readEnd to writeEnd
    }

    private fun sendError(
        code: SpawnerErrorCode,
        message: String,
    ) {
        val response = SealedSpawnerResponse.Error(code, message)
        transport.sendReply(SealedSpawnerProtocol.encodeResponse(response))
    }

    private companion object {
        const val NANOS_PER_MILLI = 1_000_000L
        const val SYNTHETIC_TERMINATED_EXIT = -1
    }
}
