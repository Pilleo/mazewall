package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.subprocess.ParentPidfd
import dev.mazewall.platform.subprocess.ProcessHardening
import dev.mazewall.platform.subprocess.SeqpacketSidecarLoop
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.portal.spi.PortalFilePins
import dev.mazewall.portal.spi.PortalSealedGroupEntry
import dev.mazewall.portal.spi.PortalSealedSpawnerProtocol
import dev.mazewall.portal.spi.PortalSealedSpawnerRequest
import dev.mazewall.portal.spi.PortalSealedSpawnerResponse
import dev.mazewall.portal.spi.PortalSpawnerErrorCode
import dev.mazewall.portal.spi.verifyPortalPeerCredentials
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Unprivileged `-Xint` helper serving pre-sealed portal worker spawns over FD 3 (`SOCK_SEQPACKET`).
 *
 * Pins the host process via `pidfd_open(hostPid)` + `getppid` TOCTOU checks, locks
 * `PR_SET_DUMPABLE = 0` and `PR_SET_NO_NEW_PRIVS = 1`, verifies pinned `(st_dev, st_ino)` file
 * identities on every spawn, creates an anonymous `SOCK_STREAM` `socketpair`, binds the worker end
 * to child FD 3 via [PreExecLandlockLauncher], attaches optional cgroup v2 limits, and returns the
 * broker end via `SCM_RIGHTS`.
 */
@MazewallInternal
public object PortalSealedSpawnerMain {
    private const val CONTROL_SOCKET_RAW_FD = 3
    private const val DUPED_CONTROL_MIN_FD = 4
    private const val DEFAULT_POLL_TIMEOUT_MS = 1_000
    private const val MIN_LANDLOCK_ABI = 1
    private const val MAX_CONCURRENT_CAP = 256
    private const val MAX_ERROR_MESSAGE_CHARS = 512
    private const val MAX_RETAINED_EXIT_CODES = 256

    // SUPPRESSION-RATIONALE: [process-exit-boundary] Top-level helper main() translates any startup or loop failure into stderr + halt(1).
    @Suppress("TooGenericExceptionCaught")
    @JvmStatic
    public fun main(args: Array<String>) {
        var exitCode = 0
        try {
            require(args.isEmpty()) { "PortalSealedSpawnerMain does not accept arguments" }
            val engine = LinuxNative.snapshot()
            ProcessHardening.lockNonDumpable(engine, roleLabel = "PortalSealedSpawnerMain")
            val controlSocket = SeqpacketSocket.adoptInherited(engine, CONTROL_SOCKET_RAW_FD, DUPED_CONTROL_MIN_FD)
            controlSocket.use(engine.fileSystem) { socket ->
                runWithControlSocket(engine, socket)
            }
        } catch (failure: Error) {
            exitCode = 1
            System.err.println("portal sealed spawner failed: ${failure.message ?: failure.javaClass.name}")
            System.err.flush()
            Runtime.getRuntime().halt(1)
        } catch (failure: Exception) {
            exitCode = 1
            System.err.println("portal sealed spawner failed: ${failure.message ?: failure.javaClass.name}")
            System.err.flush()
        } finally {
            Runtime.getRuntime().halt(exitCode)
        }
    }

    private fun runWithControlSocket(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        val sealPacket =
            SeqpacketSocket.recvPacket(
                engine = engine,
                socket = controlSocket,
                maxPayloadBytes = PortalSealedSpawnerProtocol.MAX_PACKET_BYTES,
                maxFds = 0,
                rejectAnyAncillary = true,
            ) ?: return
        val seal =
            PortalSealedSpawnerProtocol.decodeRequest(sealPacket.payload) as? PortalSealedSpawnerRequest.Seal
                ?: throw IOException("Expected initial Seal request")
        val state = initializeSealedState(engine, controlSocket, seal)
        try {
            val ready =
                PortalSealedSpawnerResponse.Ready(
                    helperPid = ProcessHandle.current().pid().toInt(),
                    helperPgid = engine.process
                        .getpgid(0)
                        .getOrThrow("getpgid(0)")
                        .toInt(),
                    landlockAbi = state.landlockAbi,
                )
            SeqpacketSocket.sendPacket(engine, controlSocket, PortalSealedSpawnerProtocol.encodeResponse(ready))
            runEventLoop(engine, controlSocket, state)
        } finally {
            state.shutdownAll()
        }
    }

    private fun initializeSealedState(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        seal: PortalSealedSpawnerRequest.Seal,
    ): SpawnerState {
        validateSealMetadata(seal)
        verifyPeerCredentials(engine, controlSocket, seal.hostPid)
        val hostPidfd =
            checkNotNull(ParentPidfd.pinExpectedParent(engine, seal.hostPid)) {
                "Unexpected parent PID while pinning host pidfd: expected=${seal.hostPid}"
            }.pidfd
        return ResourceRetirement.runWithRollback(
            action = {
                lockNoNewPrivs(engine)
                val landlockAbi = probeLandlockAbi()
                check(landlockAbi >= MIN_LANDLOCK_ABI) {
                    "PortalSealedSpawnerMain requires Landlock ABI v$MIN_LANDLOCK_ABI+ (got v$landlockAbi)"
                }
                verifyPins(seal)
                val groups = seal.groups.associateBy { it.groupId }
                require(groups.size == seal.groups.size) { "Duplicate groupId in sealed portal catalog" }
                SpawnerState(engine, hostPidfd, landlockAbi, seal, groups)
            },
            rollback = {
                if (hostPidfd.isLiveForIo()) hostPidfd.close(engine.fileSystem)
            },
        )
    }

    internal fun validateSealMetadata(seal: PortalSealedSpawnerRequest.Seal) {
        require(seal.hostPid > 0 && seal.hostPgid > 0) { "Invalid host PID/PGID" }
        require(seal.maxConcurrentWorkers in 1..MAX_CONCURRENT_CAP) {
            "maxConcurrentWorkers out of bounds: ${seal.maxConcurrentWorkers}"
        }
        require(seal.groups.isNotEmpty() && seal.groups.size <= PortalSealedSpawnerProtocol.MAX_GROUPS) {
            "Sealed portal catalog must contain 1..${PortalSealedSpawnerProtocol.MAX_GROUPS} groups"
        }
        seal.groups.forEach(PortalSealedSpawnerSupport::validateSealedGroup)
    }

    internal fun verifyPeerCredentials(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        expectedHostPid: Int,
    ) {
        verifyPortalPeerCredentials(engine, controlSocket, expectedHostPid.toLong())
    }

    private fun lockNoNewPrivs(engine: NativeEngine) {
        engine.process.prctl(PrctlCommand.SetNoNewPrivs(true)).getOrThrow("prctl(PR_SET_NO_NEW_PRIVS, 1)")
        val nnp = engine.process.prctl(PrctlCommand.GetNoNewPrivs).getOrThrow("prctl(PR_GET_NO_NEW_PRIVS)")
        check(nnp == 1L) { "PortalSealedSpawnerMain PR_GET_NO_NEW_PRIVS remained $nnp" }
    }

    internal fun probeLandlockAbi(): Int = Platform.featureSnapshot.matrix.landlockAbiVersion

    internal fun verifyPins(seal: PortalSealedSpawnerRequest.Seal) {
        PortalFilePins.verifyUnchanged(Path.of(seal.javaExecutable), seal.javaExecutablePin)
        seal.groups.forEach(::verifyGroupPins)
    }

    internal fun verifyGroupPins(group: PortalSealedGroupEntry) {
        group.modulePath.zip(group.modulePathPins).forEach { (path, pin) ->
            PortalFilePins.verifyUnchanged(Path.of(path), pin)
        }
        group.guestClasspath.zip(group.guestClasspathPins).forEach { (path, pin) ->
            PortalFilePins.verifyUnchanged(Path.of(path), pin)
        }
        val bundle = group.workerBundle
        val bundlePin = group.workerBundlePin
        if (bundle != null && bundlePin != null) {
            PortalFilePins.verifyUnchanged(Path.of(bundle), bundlePin)
        }
    }

    internal fun runEventLoop(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
    ) {
        SeqpacketSidecarLoop.run(
            engine = engine,
            controlFd = controlSocket.value,
            hostPidfd = state.hostPidfd,
            defaultTimeoutMs = DEFAULT_POLL_TIMEOUT_MS,
            enforceDeadlinesAndNextTimeoutMs = { defaultMs ->
                state.reapExitedWorkers()
                defaultMs
            },
            onControlReadable = { handleControlReadable(engine, controlSocket, state) },
            label = "portal-spawner",
        )
    }

    private fun handleControlReadable(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
    ): Boolean {
        val packet =
            SeqpacketSocket.recvPacket(
                engine = engine,
                socket = controlSocket,
                maxPayloadBytes = PortalSealedSpawnerProtocol.MAX_PACKET_BYTES,
                maxFds = 0,
                rejectAnyAncillary = true,
            ) ?: return false
        val request = PortalSealedSpawnerProtocol.decodeRequest(packet.payload)
        return dispatchRequest(engine, controlSocket, state, request)
    }

    internal fun dispatchRequest(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
        request: PortalSealedSpawnerRequest,
    ): Boolean =
        when (request) {
            is PortalSealedSpawnerRequest.Seal -> {
                sendError(engine, controlSocket, PortalSpawnerErrorCode.INVALID_STATE, "Spawner is already sealed")
                true
            }
            is PortalSealedSpawnerRequest.SpawnWorker -> {
                handleSpawn(engine, controlSocket, state, request)
                true
            }
            is PortalSealedSpawnerRequest.TerminateWorker -> {
                handleTerminate(engine, controlSocket, state, request)
                true
            }
            is PortalSealedSpawnerRequest.WorkerStatus -> {
                handleStatus(engine, controlSocket, state, request)
                true
            }
            PortalSealedSpawnerRequest.Shutdown -> {
                sendResponse(engine, controlSocket, PortalSealedSpawnerResponse.Ack)
                false
            }
        }

    private fun handleSpawn(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
        request: PortalSealedSpawnerRequest.SpawnWorker,
    ) {
        val group = state.groups[request.groupId]
        val error =
            when {
                group == null -> PortalSpawnerErrorCode.UNKNOWN_GROUP to "Unknown sealed portal group: ${request.groupId}"
                state.activeWorkers.size >= state.seal.maxConcurrentWorkers -> PortalSpawnerErrorCode.CAPACITY_EXCEEDED to "Sealed worker capacity exceeded"
                else -> PortalSealedSpawnerSupport.validateSpawnRequest(request)?.let { PortalSpawnerErrorCode.INVALID_ARGUMENT to it }
            }
        if (error != null) {
            sendError(engine, controlSocket, error.first, error.second)
            return
        }
        executeSpawn(engine, controlSocket, state, checkNotNull(group), request)
    }

    // SUPPRESSION-RATIONALE: [ipc-error-boundary] Translate spawn failures into structured wire errors and clean up owned resources.
    @Suppress("TooGenericExceptionCaught")
    private fun executeSpawn(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
        group: PortalSealedGroupEntry,
        request: PortalSealedSpawnerRequest.SpawnWorker,
    ) {
        var brokerSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var workerSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var worker: ActiveWorker? = null
        var controlSendFailed = false
        try {
            PortalFilePins.verifyUnchanged(Path.of(state.seal.javaExecutable), state.seal.javaExecutablePin)
            verifyGroupPins(group)
            val pair = SeqpacketSocket.createStreamPair(engine)
            brokerSock = pair.first
            workerSock = pair.second
            val handleId = state.nextHandleId.incrementAndGet()
            val launched = launchWorkerProcess(state.seal, group, request, handleId, workerSock)
            workerSock = null // Ownership consumed by PreExecLandlockLauncher.start.
            worker = launched
            state.activeWorkers[handleId] = launched
            val response = PortalSealedSpawnerResponse.Spawned(handleId, launched.process.pid().toInt(), launched.landlockAbi)
            try {
                SeqpacketSocket.sendPacket(engine, controlSocket, PortalSealedSpawnerProtocol.encodeResponse(response), listOf(brokerSock))
            } catch (sendFailure: IOException) {
                controlSendFailed = true
                throw sendFailure
            }
            brokerSock.close(engine.fileSystem)
            brokerSock = null
        } catch (failure: Exception) {
            worker?.let {
                state.activeWorkers.remove(it.handleId)
                it.terminateAndCleanup()
            }
            workerSock?.takeIf { it.isLiveForIo() }?.close(engine.fileSystem)
            brokerSock?.takeIf { it.isLiveForIo() }?.close(engine.fileSystem)
            if (!controlSendFailed) {
                sendError(engine, controlSocket, classifySpawnError(failure), failure.message ?: failure.javaClass.simpleName)
            }
        }
    }

    internal fun classifySpawnError(failure: Throwable): PortalSpawnerErrorCode =
        when (failure) {
            is IllegalStateException -> PortalSpawnerErrorCode.INTEGRITY_FAILURE
            is IllegalArgumentException -> PortalSpawnerErrorCode.INVALID_ARGUMENT
            else -> PortalSpawnerErrorCode.SPAWN_FAILED
        }

    private fun launchWorkerProcess(
        seal: PortalSealedSpawnerRequest.Seal,
        group: PortalSealedGroupEntry,
        request: PortalSealedSpawnerRequest.SpawnWorker,
        handleId: Long,
        workerSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): ActiveWorker {
        val scratchDir = if (group.allowScratchFsWrites) PortalSealedSpawnerSupport.createScratchDir(handleId) else null
        var process: Process? = null
        var cgroupDir: Path? = null
        return ResourceRetirement.runWithFailureRollback(
            action = {
                val cgroupPrepared = group.cgroupRoot?.let { PortalSealedSpawnerSupport.createCgroupDir(Path.of(it), handleId, group) }
                cgroupDir = cgroupPrepared
                val command = PortalSealedSpawnerSupport.buildWorkerCommand(seal.javaExecutable, group, request, scratchDir)
                val readOnlyPaths = PortalSealedSpawnerSupport.buildReadOnlyPaths(seal.javaHome, group)
                val pinnedReadOnlyPaths = buildPinnedReadOnlyPaths(group)
                val result =
                    PreExecLandlockLauncher.start(
                        PreExecLandlockLaunchRequest(
                            command = command,
                            workingDir = Path.of(group.workingDir),
                            readOnlyPaths = readOnlyPaths,
                            environment = dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
                                .stripInjectionEnvVars(group.environment),
                            redirectErrorStream = true,
                            readWritePaths = scratchDir?.let(::setOf).orEmpty(),
                            inheritedFd3 = workerSock,
                            pinnedReadOnlyPaths = pinnedReadOnlyPaths,
                        ),
                    )
                process = result.process
                // PreExecLandlockLauncher spawns via posix_spawn(3), which lacks clone_args.cgroup;
                // attach post-spawn immediately before returning the worker socket over SCM_RIGHTS.
                cgroupPrepared?.let { PortalSealedSpawnerSupport.attachPidToCgroup(it, result.process.pid(), group.maxTasks) }
                val drainThread = PortalSealedSpawnerSupport.startBoundedOutputDrain(handleId, result.process)
                ActiveWorker(handleId, result.process, result.landlockAbi, cgroupPrepared, scratchDir, drainThread)
            },
            rollback = {
                process?.let { child ->
                    attempt { child.destroyForcibly() }
                    attempt { child.waitFor(PortalSealedSpawnerSupport.WORKER_EXIT_WAIT_MS, TimeUnit.MILLISECONDS) }
                }
                cgroupDir?.let { dir -> attempt { PortalSealedSpawnerSupport.removeCgroupDir(dir) } }
                scratchDir?.let { tree -> attempt { PortalSealedSpawnerSupport.deleteTreeNoFollow(tree) } }
            },
        )
    }

    private fun handleTerminate(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
        request: PortalSealedSpawnerRequest.TerminateWorker,
    ) {
        val worker = state.activeWorkers.remove(request.handleId)
        state.exitCodes.remove(request.handleId)
        worker?.terminateAndCleanup(force = request.force)
        sendResponse(engine, controlSocket, PortalSealedSpawnerResponse.Ack)
    }

    private fun handleStatus(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        state: SpawnerState,
        request: PortalSealedSpawnerRequest.WorkerStatus,
    ) {
        val worker = state.activeWorkers[request.handleId]
        if (worker == null) {
            sendResponse(engine, controlSocket, PortalSealedSpawnerResponse.Status(alive = false, exitCode = state.exitCodes[request.handleId]))
            return
        }
        val alive = worker.process.isAlive
        val code = if (alive) null else worker.process.exitValue()
        if (!alive) {
            state.activeWorkers.remove(request.handleId)
            code?.let { state.recordExitCode(request.handleId, it) }
            worker.cleanupResources()
        }
        sendResponse(engine, controlSocket, PortalSealedSpawnerResponse.Status(alive = alive, exitCode = code))
    }

    private fun sendResponse(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        response: PortalSealedSpawnerResponse,
    ) {
        SeqpacketSocket.sendPacket(engine, controlSocket, PortalSealedSpawnerProtocol.encodeResponse(response))
    }

    private fun sendError(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        code: PortalSpawnerErrorCode,
        message: String,
    ) {
        sendResponse(engine, controlSocket, PortalSealedSpawnerResponse.Error(code, message.take(MAX_ERROR_MESSAGE_CHARS)))
    }

    internal fun buildPinnedReadOnlyPaths(group: PortalSealedGroupEntry): Map<Path, PathPin> =
        buildMap {
            group.modulePath.zip(group.modulePathPins).forEach { (path, pin) ->
                put(Path.of(path), pin)
            }
            group.guestClasspath.zip(group.guestClasspathPins).forEach { (path, pin) ->
                put(Path.of(path), pin)
            }
            val bundle = group.workerBundle
            val bundlePin = group.workerBundlePin
            if (bundle != null && bundlePin != null) {
                put(Path.of(bundle), bundlePin)
            }
        }

    internal class ActiveWorker(
        val handleId: Long,
        val process: Process,
        val landlockAbi: Int,
        val cgroupDir: Path?,
        val scratchDir: Path?,
        val drainThread: Thread,
    ) {
        fun terminateAndCleanup(force: Boolean = true) {
            if (process.isAlive) {
                if (force) process.destroyForcibly() else process.destroy()
                val _ = process.waitFor(PortalSealedSpawnerSupport.WORKER_EXIT_WAIT_MS, TimeUnit.MILLISECONDS)
            }
            cleanupResources()
        }

        fun cleanupResources() {
            try {
                process.inputStream.close()
            } catch (_: IOException) {
                // Best effort so grandchildren holding stdout cannot leak the pipe FD.
            }
            drainThread.join(PortalSealedSpawnerSupport.DRAIN_JOIN_TIMEOUT_MS)
            try {
                process.outputStream.close()
            } catch (_: IOException) {
                // Best effort.
            }
            cgroupDir?.let { dir ->
                try {
                    PortalSealedSpawnerSupport.removeCgroupDir(dir)
                } catch (_: IOException) {
                    // Best-effort cgroup cleanup on worker teardown.
                } catch (_: dev.mazewall.platform.cgroup.CgroupV2UnavailableException) {
                    // Best-effort cgroup cleanup on worker teardown.
                }
            }
            scratchDir?.let { tree ->
                try {
                    PortalSealedSpawnerSupport.deleteTreeNoFollow(tree)
                } catch (_: IOException) {
                    // Best-effort scratch cleanup on worker teardown.
                }
            }
        }
    }

    internal class SpawnerState(
        private val engine: NativeEngine,
        val hostPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
        val landlockAbi: Int,
        val seal: PortalSealedSpawnerRequest.Seal,
        val groups: Map<String, PortalSealedGroupEntry>,
    ) {
        val nextHandleId = AtomicLong(0L)
        val activeWorkers = LinkedHashMap<Long, ActiveWorker>()
        val exitCodes = LinkedHashMap<Long, Int>()

        fun reapExitedWorkers() {
            val iterator = activeWorkers.entries.iterator()
            while (iterator.hasNext()) {
                val (handleId, worker) = iterator.next()
                if (!worker.process.isAlive) {
                    recordExitCode(handleId, worker.process.exitValue())
                    worker.cleanupResources()
                    iterator.remove()
                }
            }
        }

        internal fun recordExitCode(
            handleId: Long,
            exitCode: Int,
        ) {
            if (exitCodes.size >= MAX_RETAINED_EXIT_CODES) {
                exitCodes.keys.firstOrNull()?.let { exitCodes.remove(it) }
            }
            exitCodes[handleId] = exitCode
        }

        fun shutdownAll() {
            activeWorkers.values.toList().forEach { it.terminateAndCleanup(force = true) }
            activeWorkers.clear()
            if (hostPidfd.isLiveForIo()) hostPidfd.close(engine.fileSystem)
        }
    }
}
