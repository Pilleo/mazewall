@file:OptIn(MazewallExperimental::class)

package io.mazewall.portal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.PathPin
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.subprocess.ChildStdio
import io.mazewall.platform.subprocess.InheritedChildLaunchSpec
import io.mazewall.platform.subprocess.InheritedFdChildProcess
import io.mazewall.platform.subprocess.NativeChildHandle
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.portal.internal.PortalPreExecLauncher
import io.mazewall.portal.internal.PortalWorkerLaunchHandle
import io.mazewall.portal.internal.PortalWorkerModulePath
import io.mazewall.portal.spi.PortalFilePins
import io.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import io.mazewall.portal.spi.PortalSealedGroupEntry
import io.mazewall.portal.spi.PortalSealedSpawnerProtocol
import io.mazewall.portal.spi.PortalSealedSpawnerRequest
import io.mazewall.portal.spi.PortalSealedSpawnerResponse
import io.mazewall.portal.spi.PortalSpawnerErrorCode
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

/** Immutable worker group specification registered before opening a [PortalSealedSpawner]. */
@MazewallExperimental
public class PortalSealedWorkerGroup(
    public val groupId: String,
    public val workerClasspath: String,
    public val workerBundle: Path? = null,
    public val workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
    public val workingDir: Path = Path.of(System.getProperty("user.dir")),
    public val cgroupRoot: Path? = null,
    public val activeProcessorCount: Int? = null,
    environment: Map<String, String> = emptyMap(),
    extraJvmArgs: List<String> = emptyList(),
    public val allowScratchFsWrites: Boolean = false,
) {
    public val passWorkerGroup: Boolean = workerBundle != null
    public val environment: Map<String, String> = java.util.Map.copyOf(environment)
    public val extraJvmArgs: List<String> = java.util.List.copyOf(extraJvmArgs)

    init {
        require(GROUP_ID_REGEX.matches(groupId)) { "Invalid sealed worker groupId: '$groupId'" }
        require(workerClasspath.isNotBlank()) { "workerClasspath must not be blank" }
        require(activeProcessorCount == null || activeProcessorCount > 0) { "activeProcessorCount must be positive" }
    }

    private companion object {
        val GROUP_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")
    }
}

internal data class PortalSealedSpawnerLaunchClaim(
    val handle: SealedSpawnerPortalWorkerLaunch,
    val workerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    val helperPid: Long,
    val landlockAbi: Int,
    val allowScratchFsWrites: Boolean,
    val resolvedModulePath: String,
    val workerBundle: Path?,
)

internal class SealedSpawnerPortalWorkerLaunch(
    val handleId: Long,
    override val workerPid: Long,
    private val spawner: PortalSealedSpawner,
) : PortalWorkerLaunchHandle {
    private val processHandle: ProcessHandle? = ProcessHandle.of(workerPid).orElse(null)
    private val startInstant: Instant? = processHandle?.info()?.startInstant()?.orElse(null)

    override val brokerPid: Long get() = workerPid
    override val isolatedIdentity: PortalIsolatedLaunchIdentity? get() = null
    override val output: InputStream = InputStream.nullInputStream()

    override val isAlive: Boolean
        get() {
            val handle = processHandle ?: return false
            if (!handle.isAlive) return false
            val observed = handle.info().startInstant().orElse(null)
            return if (startInstant == null) {
                spawner.queryStatusAlive(handleId)
            } else {
                observed == startInstant
            }
        }

    override fun exitCodeOrNull(): Int? = spawner.queryExitCode(handleId)

    override fun terminate(deadline: Deadline?) {
        spawner.terminateWorkerQuietly(handleId, force = true)
    }

    override fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean {
        val handle = processHandle ?: return true
        return try {
            handle.onExit().get(timeout, unit)
            !isAlive
        } catch (_: TimeoutException) {
            false
        }
    }
}

/**
 * Unprivileged pre-lockdown portal worker spawner communicating with `PortalSealedSpawnerMain`
 * over a pre-opened `SOCK_SEQPACKET` FD-3 channel.
 *
 * Open before `ProcessLockdown.install(...)`. After lockdown, spawn requests exchange only
 * registered group IDs and attestation tokens over `write(2)`/`recvmsg(MSG_CMSG_CLOEXEC)` and
 * receive an already-connected anonymous `AF_UNIX` `SOCK_STREAM` worker socket via `SCM_RIGHTS`
 * without calling `execve(2)`, `socket(2)`, or `connect(2)` on the host JVM.
 */
@MazewallExperimental
public class PortalSealedSpawner internal constructor(
    private val engine: NativeEngine,
    private val child: NativeChildHandle,
    private val stderrDrain: HelperStderrDrain,
    private val entries: Map<String, PortalSealedGroupEntry>,
    public val landlockAbi: Int,
) : AutoCloseable {
    private val rpcLock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private val poisoned = AtomicBoolean(false)

    public val groupIds: Set<String> = java.util.Set.copyOf(entries.keys)
    public val helperPid: Long get() = child.pid.toLong()
    public val isOpen: Boolean get() = !closed.get() && !poisoned.get() && child.isAlive()

    internal val defaultGroupId: String? get() = groupIds.singleOrNull()

    internal fun spawnWorkerClaim(
        groupId: String,
        parentSession: String,
        startupTimeoutMs: Long,
        launchContractArg: String,
        workerGeneration: String,
    ): PortalSealedSpawnerLaunchClaim {
        ensureOperational()
        val entry = requireNotNull(entries[groupId]) { "Unregistered sealed portal group: '$groupId'" }
        val request =
            PortalSealedSpawnerRequest.SpawnWorker(
                groupId = groupId,
                parentSession = parentSession,
                startupTimeoutMs = startupTimeoutMs,
                launchContractArg = launchContractArg,
                workerGeneration = workerGeneration,
            )
        val packet = exchange(request, maxFds = PortalSealedSpawnerProtocol.MAX_REPLY_FDS, rejectAnyAncillary = false)
        val decoded =
            ResourceRetirement.runWithFailureRollback(
                action = { PortalSealedSpawnerProtocol.decodeResponse(packet.payload) },
                rollback = {
                    attempt { closeGenericDescriptors(packet.descriptors) }
                    poisonFailClosed()
                },
            )
        val response =
            decoded as? PortalSealedSpawnerResponse.Spawned ?: run {
                closeGenericDescriptors(packet.descriptors)
                if (packet.descriptors.isNotEmpty()) {
                    poisonFailClosed()
                }
                throw unexpectedResponse("SpawnWorker", decoded)
            }
        val received = packet.descriptors.singleOrNull()
        if (received == null) {
            closeGenericDescriptors(packet.descriptors)
            terminateWorkerQuietly(response.handleId, force = true)
            poisonFailClosed()
            throw IOException("Expected exactly 1 worker socket FD from PortalSealedSpawnerMain, got ${packet.descriptors.size}")
        }
        val workerSocket = FileDescriptor.withRole(received, FileDescriptorRole.UnixSocket)
        val handle = SealedSpawnerPortalWorkerLaunch(response.handleId, response.workerPid.toLong(), this)
        return PortalSealedSpawnerLaunchClaim(
            handle = handle,
            workerSocket = workerSocket,
            helperPid = helperPid,
            landlockAbi = response.landlockAbi,
            allowScratchFsWrites = entry.allowScratchFsWrites,
            resolvedModulePath = entry.modulePath.joinToString(File.pathSeparator),
            workerBundle = entry.workerBundle?.let(Path::of),
        )
    }

    internal fun terminateWorkerQuietly(
        handleId: Long,
        force: Boolean,
    ) {
        if (!isOpen) return
        try {
            val packet =
                exchange(
                    request = PortalSealedSpawnerRequest.TerminateWorker(handleId, force),
                    maxFds = 0,
                    rejectAnyAncillary = true,
                )
            val _ = PortalSealedSpawnerProtocol.decodeResponse(packet.payload)
        } catch (_: IOException) {
            // Spawner death tears down all tracked children automatically.
        } catch (_: IllegalStateException) {
            // Spawner already closed or poisoned.
        }
    }

    internal fun queryExitCode(handleId: Long): Int? {
        if (!isOpen) return null
        return try {
            val packet =
                exchange(
                    request = PortalSealedSpawnerRequest.WorkerStatus(handleId),
                    maxFds = 0,
                    rejectAnyAncillary = true,
                )
            val response = PortalSealedSpawnerProtocol.decodeResponse(packet.payload)
            (response as? PortalSealedSpawnerResponse.Status)?.exitCode
        } catch (_: IOException) {
            null
        } catch (_: IllegalStateException) {
            null
        }
    }

    internal fun queryStatusAlive(handleId: Long): Boolean {
        if (!isOpen) return false
        return try {
            val packet =
                exchange(
                    request = PortalSealedSpawnerRequest.WorkerStatus(handleId),
                    maxFds = 0,
                    rejectAnyAncillary = true,
                )
            val response = PortalSealedSpawnerProtocol.decodeResponse(packet.payload)
            (response as? PortalSealedSpawnerResponse.Status)?.alive ?: false
        } catch (_: IOException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val retirement = ResourceRetirement()
        var shutdownSent = false
        retirement.attempt {
            try {
                shutdownSent = sendShutdownQuietly()
            } finally {
                if (!shutdownSent) {
                    reapHelper()
                }
            }
        }
        retirement.attempt { child.closeAllStreams() }
        retirement.attempt { reapHelper() }
        retirement.attempt { stderrDrain.close() }
        retirement.finish()
    }

    private fun sendShutdownQuietly(): Boolean {
        if (poisoned.get() || !rpcLock.tryLock(CLOSE_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)) return false
        return try {
            if (child.isAlive()) {
                SeqpacketSocket.writePacket(
                    engine,
                    child.controlSocket,
                    PortalSealedSpawnerProtocol.encodeRequest(PortalSealedSpawnerRequest.Shutdown),
                )
                val _ =
                    SeqpacketSocket.recvPacket(
                        engine = engine,
                        socket = child.controlSocket,
                        maxPayloadBytes = PortalSealedSpawnerProtocol.MAX_PACKET_BYTES,
                        maxFds = 0,
                        rejectAnyAncillary = true,
                    )
            }
            true
        } catch (_: IOException) {
            // Closing socket + reaping terminates the helper regardless.
            false
        } finally {
            rpcLock.unlock()
        }
    }

    private fun reapHelper() {
        if (!child.isAlive()) return
        val exited =
            try {
                child.awaitExit(HELPER_EXIT_WAIT_MS) != null
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
        if (!exited) {
            child.signalKill()
            try {
                val _ = child.awaitExit(HELPER_KILL_WAIT_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun exchange(
        request: PortalSealedSpawnerRequest,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
    ): io.mazewall.ffi.networking.SeqpacketMessage {
        ensureOperational()
        val encoded = PortalSealedSpawnerProtocol.encodeRequest(request)
        acquireRpcLock()
        try {
            ensureOperational()
            var received: List<FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>> = emptyList()
            return ResourceRetirement.runWithFailureRollback(
                action = {
                    SeqpacketSocket.writePacket(engine, child.controlSocket, encoded)
                    val packet =
                        SeqpacketSocket.recvPacket(
                            engine = engine,
                            socket = child.controlSocket,
                            maxPayloadBytes = PortalSealedSpawnerProtocol.MAX_PACKET_BYTES,
                            maxFds = maxFds,
                            rejectAnyAncillary = rejectAnyAncillary,
                        ) ?: throw IOException("PortalSealedSpawnerMain closed control channel unexpectedly")
                    received = packet.descriptors
                    packet
                },
                rollback = {
                    attempt { closeGenericDescriptors(received) }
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
                throw InterruptedIOException("Interrupted waiting for PortalSealedSpawner RPC lock").also {
                    it.initCause(interrupted)
                }
            }
        if (!acquired) {
            throw IOException("Timed out acquiring PortalSealedSpawner RPC lock")
        }
    }

    private fun poisonFailClosed() {
        poisoned.set(true)
        try {
            child.closeControlSocket()
        } catch (_: IOException) {
            // Keep poisoned state regardless.
        }
    }

    private fun ensureOperational() {
        check(!closed.get() && !poisoned.get()) { "PortalSealedSpawner is closed or poisoned" }
        if (!child.isAlive()) {
            throw IOException("PortalSealedSpawnerMain helper process has terminated")
        }
    }

    private fun closeGenericDescriptors(descriptors: List<FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>>) {
        descriptors.forEach { fd ->
            if (fd.isLiveForIo()) {
                try {
                    fd.close(engine.fileSystem)
                } catch (_: IOException) {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private fun unexpectedResponse(
        operation: String,
        response: PortalSealedSpawnerResponse,
    ): Exception =
        when (response) {
            is PortalSealedSpawnerResponse.Error ->
                when (response.code) {
                    PortalSpawnerErrorCode.UNKNOWN_GROUP,
                    PortalSpawnerErrorCode.INVALID_ARGUMENT,
                    -> IllegalArgumentException(response.message)
                    PortalSpawnerErrorCode.INVALID_STATE,
                    PortalSpawnerErrorCode.CAPACITY_EXCEEDED,
                    PortalSpawnerErrorCode.INTEGRITY_FAILURE,
                    PortalSpawnerErrorCode.UNKNOWN_HANDLE,
                    -> IllegalStateException("${response.code}: ${response.message}")
                    PortalSpawnerErrorCode.SPAWN_FAILED -> IOException(response.message)
                }
            is PortalSealedSpawnerResponse.Ready,
            is PortalSealedSpawnerResponse.Spawned,
            is PortalSealedSpawnerResponse.Status,
            PortalSealedSpawnerResponse.Ack,
            -> IOException("Unexpected response to $operation: $response")
        }

    internal class HelperStderrDrain(
        private val stream: InputStream?,
    ) : AutoCloseable {
        private val buffer = StringBuilder()
        private val thread: Thread? =
            stream?.let { input ->
                Thread.ofPlatform().daemon(true).name("portal-sealed-spawner-stderr").start {
                    val chunk = ByteArray(STDERR_CHUNK_BYTES)
                    try {
                        while (true) {
                            val read = input.read(chunk)
                            if (read <= 0) break
                            appendBounded(String(chunk, 0, read, Charsets.UTF_8))
                        }
                    } catch (_: IOException) {
                        // Stream closed during shutdown.
                    }
                }
            }

        private fun appendBounded(text: String) {
            synchronized(buffer) {
                buffer.append(text)
                if (buffer.length > MAX_STDERR_CHARS) {
                    buffer.delete(0, buffer.length - MAX_STDERR_CHARS)
                }
            }
        }

        fun snapshot(): String = synchronized(buffer) { buffer.toString() }

        override fun close() {
            stream?.let {
                try {
                    it.close()
                } catch (_: IOException) {
                    // Best-effort close.
                }
            }
            thread?.join(STDERR_JOIN_TIMEOUT_MS)
        }
    }

    @MazewallExperimental
    public companion object {
        private const val HELPER_MAIN_CLASS = "io.mazewall.portal.worker.PortalSealedSpawnerMain"
        private const val DEFAULT_MAX_CONCURRENT_WORKERS = 16
        private const val MAX_CONCURRENT_WORKERS_CAP = 256
        private const val DEFAULT_HEAP_BYTES = 64L * 1024L * 1024L
        private const val RPC_LOCK_TIMEOUT_SECONDS = 30L
        private const val CLOSE_LOCK_TIMEOUT_SECONDS = 2L
        private const val HELPER_EXIT_WAIT_MS = 5_000L
        private const val HELPER_KILL_WAIT_MS = 2_000L
        private const val STDERR_CHUNK_BYTES = 2_048
        private const val MAX_STDERR_CHARS = 16_384
        private const val STDERR_JOIN_TIMEOUT_MS = 500L
        private const val NANOS_PER_MICRO = 1_000L

        @JvmStatic
        public fun builder(): Builder = Builder()

        private fun openInternal(
            groups: List<PortalSealedWorkerGroup>,
            maxConcurrentWorkers: Int,
            javaExecutableOverride: Path?,
        ): PortalSealedSpawner {
            ContainmentChildLaunch.requireUnfiltered("PortalSealedSpawner")
            val defaultJavaHome = Path.of(System.getProperty("java.home")).toRealPath()
            val javaExecutable = (javaExecutableOverride ?: defaultJavaHome.resolve("bin").resolve("java")).toRealPath()
            val javaHome =
                javaExecutable.parent
                    ?.parent
                    ?.takeIf { Files.isRegularFile(it.resolve("release")) || Files.isRegularFile(it.resolve("lib/modules")) }
                    ?: defaultJavaHome
            val javaPin = PortalFilePins.capture(javaExecutable)
            val entries = groups.map(::pinGroup)
            val helperModulePath = entries.first().modulePath
            require(entries.all { it.modulePath == helperModulePath }) {
                "All registered PortalSealedWorkerGroup entries must share the same trusted module path"
            }
            val helperArgv = buildHelperCommand(javaExecutable, helperModulePath)
            val engine = LinuxNative.snapshot()
            val poller = SubprocessEpollPoller.shared()
            val child =
                InheritedFdChildProcess.spawnSeqpacket(
                    engine = engine,
                    poller = poller,
                    spec =
                        InheritedChildLaunchSpec(
                            executablePath = javaExecutable.toString(),
                            argv = helperArgv,
                            workingDir = "/",
                            stdin = ChildStdio.DevNull,
                            stdout = ChildStdio.DevNull,
                            stderr = ChildStdio.Pipe,
                        ),
                )
            val stderrDrain = HelperStderrDrain(child.stderrStream)
            return sealAndWrap(engine, child, stderrDrain, javaExecutable, javaPin, javaHome, maxConcurrentWorkers, entries)
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returns owned PortalSealedSpawner to caller on success; rollback closes child on failure.
        @Suppress("MissingUseCall")
        private fun sealAndWrap(
            engine: NativeEngine,
            child: NativeChildHandle,
            stderrDrain: HelperStderrDrain,
            javaExecutable: Path,
            javaPin: PathPin.Pinned,
            javaHome: Path,
            maxConcurrentWorkers: Int,
            entries: List<PortalSealedGroupEntry>,
        ): PortalSealedSpawner {
            val hostPid = ProcessHandle.current().pid().toInt()
            val hostPgid = engine.process
                .getpgid(0)
                .getOrThrow("getpgid(0)")
                .toInt()
            val sealRequest =
                PortalSealedSpawnerRequest.Seal(
                    hostPid = hostPid,
                    hostPgid = hostPgid,
                    javaExecutable = javaExecutable.toString(),
                    javaExecutablePin = javaPin,
                    javaHome = javaHome.toString(),
                    maxConcurrentWorkers = maxConcurrentWorkers,
                    groups = entries,
                )
            return ResourceRetirement.runWithFailureRollback(
                action = {
                    SeqpacketSocket.writePacket(engine, child.controlSocket, PortalSealedSpawnerProtocol.encodeRequest(sealRequest))
                    val reply =
                        SeqpacketSocket.recvPacket(
                            engine = engine,
                            socket = child.controlSocket,
                            maxPayloadBytes = PortalSealedSpawnerProtocol.MAX_PACKET_BYTES,
                            maxFds = 0,
                            rejectAnyAncillary = true,
                        ) ?: throw IOException("PortalSealedSpawnerMain closed channel before Ready:\n${stderrDrain.snapshot()}")
                    val ready = PortalSealedSpawnerProtocol.decodeResponse(reply.payload)
                    if (ready !is PortalSealedSpawnerResponse.Ready) {
                        error("PortalSealedSpawnerMain failed to seal ($ready):\n${stderrDrain.snapshot()}")
                    }
                    check(ready.helperPid.toLong() == child.pid.toLong() && ready.landlockAbi >= 1) {
                        "PortalSealedSpawnerMain attestation mismatch: ready=$ready childPid=${child.pid}"
                    }
                    PortalSealedSpawner(engine, child, stderrDrain, entries.associateBy { it.groupId }, ready.landlockAbi)
                },
                rollback = {
                    val diag = stderrDrain.snapshot()
                    attempt { child.closeAllStreams() }
                    attempt { child.signalKill() }
                    attempt {
                        val _ = child.awaitExit(HELPER_KILL_WAIT_MS)
                    }
                    attempt { stderrDrain.close() }
                    if (diag.isNotBlank()) {
                        record(IllegalStateException("PortalSealedSpawnerMain startup diagnostics:\n$diag"))
                    }
                },
            )
        }

        private fun pinGroup(group: PortalSealedWorkerGroup): PortalSealedGroupEntry {
            io.mazewall.portal.spi.PortalWorkerLaunchSecurity
                .validateWorkerJvmArgs(group.extraJvmArgs, "sealed group '${group.groupId}'")
            io.mazewall.portal.spi.PortalWorkerLaunchSecurity
                .rejectInjectionEnvVars(group.environment, "sealed group '${group.groupId}'")
            val split = PortalWorkerModulePath.requireModuleSplit(group.workerClasspath)
            val modulePaths = split.modulePath.map { it.toRealPath() }
            val guestPaths = split.guestClasspath.map { it.toRealPath() }
            val bundlePath = group.workerBundle?.toRealPath()
            val profile = group.workerProfile
            val cpuQuota = profile.cpuLimit
                ?.quota
                ?.toNanos()
                ?.let { it / NANOS_PER_MICRO }
            val cpuPeriod = profile.cpuLimit
                ?.period
                ?.toNanos()
                ?.let { it / NANOS_PER_MICRO }
            return PortalSealedGroupEntry(
                groupId = group.groupId,
                modulePath = modulePaths.map(Path::toString),
                modulePathPins = modulePaths.map(PortalFilePins::capture),
                guestClasspath = guestPaths.map(Path::toString),
                guestClasspathPins = guestPaths.map(PortalFilePins::capture),
                workerBundle = bundlePath?.toString(),
                workerBundlePin = bundlePath?.let(PortalFilePins::capture),
                workingDir = group.workingDir.toRealPath().toString(),
                maxHeapBytes = profile.maxHeapBytes ?: DEFAULT_HEAP_BYTES,
                maxOpenFiles = profile.resources.maxOpenFiles,
                maxConcurrency = profile.maxConcurrencyPerWorker,
                activeProcessorCount = group.activeProcessorCount,
                cgroupRoot = group.cgroupRoot?.toRealPath()?.toString(),
                memoryMaxBytes = profile.memoryMaxBytes,
                cpuQuotaMicros = cpuQuota,
                cpuPeriodMicros = cpuPeriod,
                maxTasks = profile.maxTasks,
                environment = group.environment,
                extraJvmArgs = group.extraJvmArgs,
                allowScratchFsWrites = group.allowScratchFsWrites,
                passWorkerGroup = group.passWorkerGroup,
            )
        }

        private fun buildHelperCommand(
            javaExecutable: Path,
            modulePath: List<String>,
        ): List<String> =
            listOf(
                javaExecutable.toString(),
                "-Xint",
                "-XX:+UseSerialGC",
                "-Xms8m",
                "-Xmx32m",
                "-XX:ActiveProcessorCount=1",
                "-XX:+ExitOnOutOfMemoryError",
                "-XX:+DisableAttachMechanism",
                "-XX:-EnableDynamicAgentLoading",
                "-XX:-UsePerfData",
                "-XX:-UseContainerSupport",
                "--module-path",
                modulePath.joinToString(File.pathSeparator),
                "--enable-native-access=${PortalWorkerModulePath.NATIVE_ACCESS_MODULES.joinToString(",")}",
                "--module",
                "${PortalWorkerModulePath.WORKER_MODULE}/$HELPER_MAIN_CLASS",
            )
    }

    /** Fluent builder registering immutable [PortalSealedWorkerGroup] entries before [open]. */
    @MazewallExperimental
    public class Builder internal constructor() {
        private val groups = LinkedHashMap<String, PortalSealedWorkerGroup>()
        private var maxConcurrentWorkers: Int = DEFAULT_MAX_CONCURRENT_WORKERS
        private var javaExecutable: Path? = null

        public fun registerGroup(group: PortalSealedWorkerGroup): Builder =
            apply {
                require(!groups.containsKey(group.groupId)) { "Duplicate sealed portal groupId: '${group.groupId}'" }
                groups[group.groupId] = group
            }

        public fun maxConcurrentWorkers(limit: Int): Builder =
            apply {
                require(limit in 1..MAX_CONCURRENT_WORKERS_CAP) {
                    "maxConcurrentWorkers ($limit) must be in 1..$MAX_CONCURRENT_WORKERS_CAP"
                }
                this.maxConcurrentWorkers = limit
            }

        public fun javaExecutable(path: Path): Builder =
            apply {
                require(Files.isRegularFile(path)) { "javaExecutable must exist: $path" }
                this.javaExecutable = path
            }

        public fun open(): PortalSealedSpawner {
            require(groups.isNotEmpty()) { "PortalSealedSpawner requires at least one registered group" }
            return openInternal(groups.values.toList(), maxConcurrentWorkers, javaExecutable)
        }
    }
}
