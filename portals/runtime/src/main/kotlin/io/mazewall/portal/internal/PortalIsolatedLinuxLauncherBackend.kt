package io.mazewall.portal.internal
import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.destroyForciblyWithDescendants
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.PortalWorkerGeneration
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit

/** Linux implementation whose privilege is limited to launch setup and owned-resource cleanup. */
internal class PortalIsolatedLinuxLauncherBackend(
    private val registry: PortalIsolatedLauncherRegistry,
    private val preExecLandlock: Boolean = false,
) : PortalIsolatedLauncherBackend {
    private val cgroupRoot = requireNotNull(registry.cgroupRoot) { "isolated launcher requires a cgroup v2 root" }
    private val endpointRoot = registry.socketPath.parent.resolve("workers")

    override fun prepare(
        entry: PortalIsolatedLauncherEntry,
        request: PortalIsolatedLaunchRequest,
        credentials: PortalIsolatedWorkerCredentials,
        launchId: UUID,
        deadline: Deadline,
    ): PortalIsolatedPreparedWorker {
        val resources = PrepareResources()
        return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
            action = {
                val moduleSplit = PortalWorkerModulePath.partitionOrNull(entry.classpath)
                val classpath =
                    if (moduleSplit != null) {
                        (moduleSplit.modulePath + moduleSplit.guestClasspath).joinToString(File.pathSeparator) { it.toString() }
                    } else {
                        entry.classpath.joinToString(File.pathSeparator)
                    }
                val manifests = PortalWorkerGeneration.readManifests(classpath)
                require(manifests.isNotEmpty() && manifests.all { it.policyProfile == entry.profile && it.isolationGroup == entry.isolationGroup }) {
                    "isolated launcher registry does not match worker manifests"
                }
                val serviceGeneration =
                    PortalWorkerGeneration.capture(
                        classpath,
                        entry.workerBundle,
                        manifests,
                        expectedArtifactDigest = entry.workerArtifact,
                    )
                require(serviceGeneration.manifests == request.generation.manifests) {
                    "isolated launcher worker manifests do not match the broker request"
                }
                val openedEndpoint = WorkerEndpoint.create(endpointRoot, credentials).also { resources.endpoint = it }
                if (preExecLandlock) {
                    val landlockAbi = probeLandlockAbi()
                    check(landlockAbi >= MIN_PRE_EXEC_LANDLOCK_ABI) {
                        "isolated pre-exec Landlock requires ABI v1+ (observed v$landlockAbi)"
                    }
                }
                val command =
                    PortalIsolatedLaunchCommand.build(
                        registry.javaPath,
                        registry.unsharePath,
                        registry.setprivPath,
                        entry,
                        request,
                        serviceGeneration,
                        credentials,
                        openedEndpoint.socketPath,
                        launchId,
                        options =
                            PortalIsolatedLaunchCommand.Options(
                                bwrapPath = if (preExecLandlock) null else PortalIsolatedLaunchCommand.defaultBwrapPath(),
                                preExecLandlock = preExecLandlock,
                            ),
                    )
                val startedProcess = startIsolatedProcess(command, entry).also { resources.process = it }
                val startedPump = PortalWorkerOutput(startedProcess.inputStream).also { resources.pump = it }
                val acceptedWorker = acceptWorker(openedEndpoint, startedProcess, deadline).also { resources.worker = it }
                val peer = UnixPeerCredentials.observe(LinuxNative.snapshot(), acceptedWorker)
                require(peer.uid == credentials.uid && peer.gid == credentials.gid) {
                    "isolated worker peer credentials do not match its lease"
                }
                val observation = PortalIsolatedWorkerObservation.observe(peer.pid, credentials, startedProcess.pid())
                isolatedLaunchContract().checkDescriptors(peer.pid)
                isolatedLaunchContract().checkStdio(peer.pid)
                val ownedCgroup =
                    RealPortalCgroupController.createAndAttachOwned(cgroupRoot, peer.pid, entry.workerProfile).also {
                        resources.cgroup = it
                    }
                entry.workerProfile.maxTasks?.let { RealPortalCgroupController.verifyTaskCount(ownedCgroup, it) }
                openedEndpoint.closeListener()
                PortalIsolatedPreparedWorker(
                    launchId = launchId,
                    brokerVisiblePid = peer.pid,
                    workerPid = observation.workerPid,
                    generation = serviceGeneration,
                    workerSocket = acceptedWorker,
                    retireAction = WorkerLifetime(startedProcess, observation, startedPump, ownedCgroup, openedEndpoint)::retire,
                )
            },
            rollback = {
                resources.rollback(this, ::releaseCgroup)
            },
        )
    }

    private class PrepareResources {
        var endpoint: WorkerEndpoint? = null
        var process: Process? = null
        var pump: PortalWorkerOutput? = null
        var worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var cgroup: PortalCgroupHandle? = null

        fun rollback(
            retirement: io.mazewall.platform.fd.ResourceRetirement,
            releaseCgroup: (PortalCgroupHandle) -> Unit,
        ) {
            worker?.let { retirement.attempt { RealSocketManager.close(it) } }
            process?.let { child ->
                retirement.attempt { child.destroyForciblyWithDescendants() }
                retirement.attempt { check(child.waitFor(PROCESS_EXIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)) }
            }
            pump?.let { output ->
                retirement.attempt {
                    output.thread.join(OUTPUT_JOIN_TIMEOUT_MS)
                    check(!output.thread.isAlive) { "isolated worker output pump did not exit" }
                }
                retirement.record(IllegalStateException("isolated worker startup diagnostics: ${output.snapshot()}"))
            }
            cgroup?.let { handle -> retirement.attempt { releaseCgroup(handle) } }
            endpoint?.let { owner -> retirement.attempt { owner.retire() } }
        }
    }

    private fun startIsolatedProcess(
        command: List<String>,
        entry: PortalIsolatedLauncherEntry,
    ): Process {
        if (!preExecLandlock) {
            return ProcessBuilder(command)
                .redirectErrorStream(true)
                .also { it.environment().clear() }
                .start()
        }
        val unshareReal = registry.unsharePath.toRealPath()
        val javaReal = registry.javaPath.toRealPath()
        val setprivReal = registry.setprivPath.toRealPath()
        val defaultJavaHome = Path.of(System.getProperty("java.home")).toRealPath()
        val targetJavaHome =
            javaReal.parent
                ?.parent
                ?.takeIf { Files.isRegularFile(it.resolve("release")) || Files.isRegularFile(it.resolve("lib/modules")) }
                ?: defaultJavaHome
        val readOnlyPaths =
            buildSet {
                add(targetJavaHome)
                add(javaReal)
                add(unshareReal)
                add(setprivReal)
                add(entry.workerBundle.toRealPath())
                entry.classpath.forEach { add(it.toRealPath()) }
            }
        return PreExecLandlockLauncher
            .start(
                PreExecLandlockLaunchRequest(
                    command = command,
                    workingDir = Path.of("/"),
                    readOnlyPaths = readOnlyPaths,
                    environment = emptyMap(),
                    redirectErrorStream = true,
                    // Pre-exec Landlock ABI v1+ denies /tmp entirely (EACCES), stronger than an empty tmpfs.
                    extraExecutables = setOf(unshareReal, javaReal, setprivReal),
                ),
            ).process
    }

    private fun probeLandlockAbi(): Int =
        when (
            val result =
                LinuxNative.snapshot().raw.syscall(
                    NativeConstants.LANDLOCK_CREATE_RULESET_NR,
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(NativeConstants.LANDLOCK_CREATE_RULESET_VERSION),
                )
        ) {
            is LinuxNative.SyscallResult.Success -> result.value.toInt()
            is LinuxNative.SyscallResult.Error -> -1
        }

    private fun acceptWorker(
        endpoint: WorkerEndpoint,
        process: Process,
        deadline: Deadline,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        AcceptedSocketHandoff.acceptWithin(
            listener = endpoint.listener,
            socketPath = endpoint.socketPath.toString(),
            deadline = deadline,
            sockets = RealSocketManager,
            label = "isolated worker",
            pollSliceMs = ACCEPT_POLL_MS,
            isAlive = process::isAlive,
            terminate = process::destroyForciblyWithDescendants,
        )

    private fun releaseCgroup(handle: PortalCgroupHandle) {
        val deadline = Deadline.afterMillis(PROCESS_EXIT_TIMEOUT_MS)
        while (Files.readString(handle.directory.resolve("cgroup.procs")).isNotBlank()) {
            check(!deadline.isExpired()) { "isolated worker cgroup did not become empty" }
            Thread.sleep(CGROUP_POLL_MS)
        }
        RealPortalCgroupController.release(handle)
    }

    private inner class WorkerLifetime(
        private val process: Process,
        private val observation: PortalIsolatedWorkerObservation,
        private val output: PortalWorkerOutput,
        private val cgroup: PortalCgroupHandle,
        private val endpoint: WorkerEndpoint,
    ) {
        fun retire() {
            val cleanup = CleanupCollector()
            cleanup.attempt("isolated worker process termination") { process.destroyForciblyWithDescendants() }
            cleanup.attempt("isolated worker launcher reap") {
                check(process.waitFor(PROCESS_EXIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)) { "isolated worker launcher did not exit" }
            }
            cleanup.attempt("isolated worker JVM reap") { observation.awaitExit(PROCESS_EXIT_TIMEOUT_MS) }
            cleanup.attempt("isolated worker output pump") {
                output.thread.join(OUTPUT_JOIN_TIMEOUT_MS)
                check(!output.thread.isAlive) { "isolated worker output pump did not exit" }
            }
            cleanup.attempt("isolated worker cgroup") { releaseCgroup(cgroup) }
            cleanup.attempt("isolated worker endpoint") { endpoint.retire() }
            // Never inspect untrusted guest stdout/stderr to decide retirement success:
            // throwing here after OS cleanup succeeded prevents WorkerRetired from releasing
            // the UID/GID credential lease (permanent credential-pool exhaustion DoS).
            cleanup.outcome().failureOrNull()?.let { throw it }
        }
    }

    private class WorkerEndpoint private constructor(
        val directory: Path,
        val socketPath: Path,
        val listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : Retireable {
        private var listenerClosed = false

        fun closeListener() {
            if (!listenerClosed) {
                try {
                    RealSocketManager.close(listener)
                    listenerClosed = true
                } catch (nativeFailure: io.mazewall.platform.fd.NativeCloseFailure) {
                    listenerClosed = true
                    throw nativeFailure
                }
            }
        }

        override fun retire() {
            val cleanup = CleanupCollector()
            cleanup.attempt("isolated worker listener") { closeListener() }
            cleanup.attempt("isolated worker socket path") { Files.deleteIfExists(socketPath) }
            cleanup.attempt("isolated worker endpoint directory") { Files.deleteIfExists(directory) }
            cleanup.outcome().failureOrNull()?.let { throw it }
        }

        companion object {
            fun create(
                root: Path,
                credentials: PortalIsolatedWorkerCredentials,
            ): WorkerEndpoint {
                val directory =
                    Files.createTempDirectory(
                        root,
                        "launch-",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx--x--x")),
                    )
                val socketPath = directory.resolve("worker.sock")
                var listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
                return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                    action = {
                        require(socketPath.toString().toByteArray(Charsets.UTF_8).size <= PrivateUnixEndpoint.MAX_SUN_PATH_BYTES) {
                            "isolated worker socket path exceeds sockaddr_un"
                        }
                        val opened = RealSocketManager.createUnixServer(socketPath.toString()).also { listener = it }
                        Files.setPosixFilePermissions(socketPath, PosixFilePermissions.fromString("rw-------"))
                        setOwner(socketPath, credentials)
                        WorkerEndpoint(directory, socketPath, opened)
                    },
                    rollback = {
                        listener?.let { fd -> attempt { RealSocketManager.close(fd) } }
                        attempt { Files.deleteIfExists(socketPath) }
                        attempt { Files.deleteIfExists(directory) }
                    },
                )
            }

            private fun setOwner(
                path: Path,
                credentials: PortalIsolatedWorkerCredentials,
            ) {
                Files.setAttribute(path, "unix:uid", credentials.uid.toInt(), NOFOLLOW_LINKS)
                Files.setAttribute(path, "unix:gid", credentials.gid.toInt(), NOFOLLOW_LINKS)
            }
        }
    }

    private companion object {
        const val MIN_PRE_EXEC_LANDLOCK_ABI = 1
        const val ACCEPT_POLL_MS = 50
        const val CGROUP_POLL_MS = 20L
        const val PROCESS_EXIT_TIMEOUT_MS = 5_000L
        const val OUTPUT_JOIN_TIMEOUT_MS = 1_000L
    }
}

internal class PortalIsolatedWorkerObservation private constructor(
    val brokerVisiblePid: Long,
    val workerPid: Long,
    private val startInstant: Instant,
) {
    fun awaitExit(timeoutMillis: Long) {
        val handle = ProcessHandle.of(brokerVisiblePid).orElse(null) ?: return
        if (handle.info().startInstant().orElse(null) != startInstant) return
        handle.onExit().get(timeoutMillis, TimeUnit.MILLISECONDS)
        check(!handle.isAlive || handle.info().startInstant().orElse(null) != startInstant) {
            "isolated worker JVM did not exit"
        }
    }

    companion object {
        fun observe(
            pid: Long,
            credentials: PortalIsolatedWorkerCredentials,
            launcherPid: Long,
        ): PortalIsolatedWorkerObservation {
            val handle = ProcessHandle.of(pid).orElseThrow { IllegalArgumentException("isolated worker peer PID is absent") }
            val start = handle.info().startInstant().orElseThrow { IllegalArgumentException("isolated worker has no start identity") }
            require(isDescendant(handle, launcherPid)) { "isolated worker peer is outside the owned launcher tree" }
            val status = Files.readAllLines(Path.of("/proc/$pid/status"))
            verifyStatusLines(status, pid, credentials)
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/pid")) != Files.readSymbolicLink(Path.of("/proc/self/ns/pid"))) {
                "isolated worker shares the launcher PID namespace"
            }
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/ipc")) != Files.readSymbolicLink(Path.of("/proc/self/ns/ipc"))) {
                "isolated worker shares the launcher IPC namespace"
            }
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/net")) != Files.readSymbolicLink(Path.of("/proc/self/ns/net"))) {
                "isolated worker shares the launcher NET namespace"
            }
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/mnt")) != Files.readSymbolicLink(Path.of("/proc/self/ns/mnt"))) {
                "isolated worker shares the launcher mount namespace"
            }
            val innerStatus = Files.readAllLines(Path.of("/proc/$pid/root/proc/1/status"))
            require(values(innerStatus, "NSpid:").last() == 1L) { "isolated worker procfs is not mounted for its PID namespace" }
            return PortalIsolatedWorkerObservation(pid, 1, start)
        }

        internal fun verifyStatusLines(
            status: List<String>,
            pid: Long,
            credentials: PortalIsolatedWorkerCredentials,
        ) {
            val nestedPids = values(status, "NSpid:")
            require(nestedPids.first() == pid && nestedPids.last() == 1L) { "isolated worker is not PID 1 in its private namespace" }
            val uids = values(status, "Uid:")
            require(uids.size == CREDENTIAL_COLUMN_COUNT && uids.all { it == credentials.uid }) { "isolated worker UID transition is incomplete" }
            val gids = values(status, "Gid:")
            require(gids.size == CREDENTIAL_COLUMN_COUNT && gids.all { it == credentials.gid }) { "isolated worker GID transition is incomplete" }
            require(values(status, "Groups:").isEmpty()) { "isolated worker retains supplementary groups" }
            require(
                hex(status, "CapInh:") == 0L &&
                    hex(status, "CapPrm:") == 0L &&
                    hex(status, "CapEff:") == 0L &&
                    hex(status, "CapBnd:") == 0L &&
                    hex(status, "CapAmb:") == 0L,
            ) {
                "isolated worker retains capabilities"
            }
            require(values(status, "NoNewPrivs:") == listOf(1L)) { "isolated worker lacks no-new-privileges" }
        }

        private fun isDescendant(
            handle: ProcessHandle,
            ancestorPid: Long,
        ): Boolean {
            var current: ProcessHandle? = handle
            while (current != null) {
                if (current.pid() == ancestorPid) return true
                current = current.parent().orElse(null)
            }
            return false
        }

        private fun values(
            lines: List<String>,
            key: String,
        ): List<Long> =
            lines
                .single { it.startsWith(key) }
                .substringAfter(key)
                .trim()
                .takeIf(String::isNotEmpty)
                ?.split(Regex("\\s+"))
                ?.map(String::toLong)
                .orEmpty()

        private fun hex(
            lines: List<String>,
            key: String,
        ): Long =
            lines
            .single { it.startsWith(key) }
            .substringAfter(key)
            .trim()
            .toLong(HEX_RADIX)

        private const val CREDENTIAL_COLUMN_COUNT = 4
        private const val HEX_RADIX = 16
    }
}
