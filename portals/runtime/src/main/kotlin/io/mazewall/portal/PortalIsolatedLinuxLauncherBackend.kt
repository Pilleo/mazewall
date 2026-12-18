package io.mazewall.portal

import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.destroyForciblyWithDescendants
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.RealSocketManager
import java.io.File
import java.io.IOException
import java.net.UnixDomainSocketAddress
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Linux implementation whose privilege is limited to launch setup and owned-resource cleanup. */
internal class PortalIsolatedLinuxLauncherBackend(
    private val registry: PortalIsolatedLauncherRegistry,
) : PortalIsolatedLauncherBackend {
    private val cgroupRoot = requireNotNull(registry.cgroupRoot) { "isolated launcher requires a cgroup v2 root" }
    private val endpointRoot = registry.socketPath.parent.resolve("workers")

    @Suppress("TooGenericExceptionCaught")
    override fun prepare(
        entry: PortalIsolatedLauncherEntry,
        request: PortalIsolatedLaunchRequest,
        credentials: PortalIsolatedWorkerCredentials,
        launchId: UUID,
        deadline: Deadline,
    ): PortalIsolatedPreparedWorker {
        var endpoint: WorkerEndpoint? = null
        var process: Process? = null
        var pump: PortalWorkerOutput? = null
        var worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var cgroup: PortalCgroupHandle? = null
        try {
            val classpath = entry.classpath.joinToString(File.pathSeparator)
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
            endpoint = WorkerEndpoint.create(endpointRoot, credentials)
            val command =
                PortalIsolatedLaunchCommand.build(
                    registry.javaPath,
                    registry.unsharePath,
                    registry.setprivPath,
                    entry,
                    request,
                    serviceGeneration,
                    credentials,
                    endpoint.socketPath,
                    launchId,
                )
            process =
                ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .also { it.environment().clear() }
                    .start()
            pump = PortalWorkerOutput(process.inputStream)
            worker = acceptWorker(endpoint, process, deadline)
            val peer = UnixPeerCredentials.observe(LinuxNative, worker)
            require(peer.uid == credentials.uid && peer.gid == credentials.gid) {
                "isolated worker peer credentials do not match its lease"
            }
            val observation = PortalIsolatedWorkerObservation.observe(peer.pid, credentials, process.pid())
            isolatedLaunchContract().checkDescriptors(peer.pid)
            isolatedLaunchContract().checkStdio(peer.pid)
            cgroup = RealPortalCgroupController.createAndAttachOwned(cgroupRoot, peer.pid, entry.workerProfile)
            entry.workerProfile.maxTasks?.let { RealPortalCgroupController.verifyTaskCount(cgroup, it) }
            endpoint.closeListener()
            return PortalIsolatedPreparedWorker(
                launchId = launchId,
                brokerVisiblePid = peer.pid,
                workerPid = observation.workerPid,
                generation = serviceGeneration,
                workerSocket = worker,
                retireAction = WorkerLifetime(process, observation, pump, cgroup, endpoint)::retire,
            )
        } catch (failure: Throwable) {
            val cleanup = CleanupCollector()
            worker?.let { cleanup.attempt("isolated worker socket") { RealSocketManager.close(it) } }
            process?.let { child ->
                cleanup.attempt("isolated worker process termination") { child.destroyForciblyWithDescendants() }
                cleanup.attempt("isolated worker process reap") { check(child.waitFor(PROCESS_EXIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)) }
            }
            pump?.let { output ->
                cleanup.attempt("isolated worker output pump") {
                    output.thread.join(OUTPUT_JOIN_TIMEOUT_MS)
                    check(!output.thread.isAlive) { "isolated worker output pump did not exit" }
                }
                failure.addSuppressed(IllegalStateException("isolated worker startup diagnostics: ${output.snapshot()}"))
            }
            cgroup?.let { handle -> cleanup.attempt("isolated worker cgroup") { releaseCgroup(handle) } }
            endpoint?.let { owner -> cleanup.attempt("isolated worker endpoint") { owner.close() } }
            cleanup.outcome().failureOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    @Suppress("TooGenericExceptionCaught") // Cancellation races require one transactional accept/handoff boundary.
    private fun acceptWorker(
        endpoint: WorkerEndpoint,
        process: Process,
        deadline: Deadline,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val handoff = AcceptedSocketHandoff(RealSocketManager::close)
        val executor = Executors.newVirtualThreadPerTaskExecutor()
        var claimed: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        try {
            executor.use {
                val accepted =
                    executor.submit {
                        try {
                            handoff.publish(RealSocketManager.accept(endpoint.listener))
                        } finally {
                            handoff.completeProducer()
                        }
                    }
                try {
                    claimed = awaitAccepted(handoff, accepted, process, deadline)
                } catch (failure: Throwable) {
                    val retirement = io.mazewall.platform.fd
                        .ResourceRetirement()
                    retirement.record(failure)
                    retirement.attempt { handoff.cancel() }
                    process.destroyForciblyWithDescendants()
                    pokeAcceptLoop(endpoint.socketPath, retirement.failure ?: failure)
                    accepted.cancel(true)
                    retirement.finish()
                    throw failure
                }
            }
        } finally {
            if (executor.isTerminated) handoff.completeProducer()
        }
        return checkNotNull(claimed) { "isolated worker accept ended without a descriptor" }
    }

    private fun pokeAcceptLoop(
        socketPath: Path,
        primaryFailure: Throwable,
    ) {
        try {
            SocketChannel.open(UnixDomainSocketAddress.of(socketPath)).use { }
        } catch (pokeFailure: IOException) {
            primaryFailure.addSuppressed(pokeFailure)
        }
    }

    private fun awaitAccepted(
        handoff: AcceptedSocketHandoff,
        accepted: java.util.concurrent.Future<*>,
        process: Process,
        deadline: Deadline,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        while (true) {
            handoff.claim()?.let { return it }
            check(process.isAlive) { "isolated worker exited before connecting" }
            val remaining = deadline.remainingMillis()
            check(remaining > 0) { "isolated worker connection timed out" }
            try {
                accepted.get(minOf(remaining, ACCEPT_POLL_MS).toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                // Re-check the process and shared deadline.
            } catch (failed: ExecutionException) {
                throw (failed.cause ?: failed)
            }
        }
    }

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
            cleanup.attempt("isolated worker endpoint") { endpoint.close() }
            var failure = cleanup.outcome().failureOrNull()
            val diagnostics = output.snapshot()
            if (diagnostics.lines.any { it.contains("startup rejected") || it.startsWith("Exception in thread") }) {
                val rejected = IllegalStateException("isolated worker rejected startup: $diagnostics")
                failure?.let(rejected::addSuppressed)
                failure = rejected
            }
            failure?.let { throw it }
        }
    }

    private class WorkerEndpoint private constructor(
        val directory: Path,
        val socketPath: Path,
        val listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : AutoCloseable {
        private var listenerClosed = false

        fun closeListener() {
            if (!listenerClosed) {
                RealSocketManager.close(listener)
                listenerClosed = true
            }
        }

        override fun close() {
            val cleanup = CleanupCollector()
            cleanup.attempt("isolated worker listener") { closeListener() }
            cleanup.attempt("isolated worker socket path") { Files.deleteIfExists(socketPath) }
            cleanup.attempt("isolated worker endpoint directory") { Files.deleteIfExists(directory) }
            cleanup.outcome().failureOrNull()?.let { throw it }
        }

        companion object {
            @Suppress("TooGenericExceptionCaught") // Endpoint creation rolls back every partially acquired native/filesystem owner.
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
                require(socketPath.toString().toByteArray(Charsets.UTF_8).size <= PrivateUnixEndpoint.MAX_SUN_PATH_BYTES) {
                    "isolated worker socket path exceeds sockaddr_un"
                }
                var listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
                try {
                    listener = RealSocketManager.createUnixServer(socketPath.toString())
                    Files.setPosixFilePermissions(socketPath, PosixFilePermissions.fromString("rw-------"))
                    setOwner(socketPath, credentials)
                    return WorkerEndpoint(directory, socketPath, listener)
                } catch (failure: Throwable) {
                    val retirement = io.mazewall.platform.fd
                        .ResourceRetirement()
                    retirement.record(failure)
                    listener?.let { fd -> retirement.attempt { RealSocketManager.close(fd) } }
                    retirement.attempt { Files.deleteIfExists(socketPath) }
                    retirement.attempt { Files.deleteIfExists(directory) }
                    retirement.finish()
                    throw failure
                }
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
            val nestedPids = values(status, "NSpid:")
            require(nestedPids.first() == pid && nestedPids.last() == 1L) { "isolated worker is not PID 1 in its private namespace" }
            require(values(status, "Uid:").all { it == credentials.uid }) { "isolated worker UID transition is incomplete" }
            require(values(status, "Gid:").all { it == credentials.gid }) { "isolated worker GID transition is incomplete" }
            require(values(status, "Groups:").isEmpty()) { "isolated worker retains supplementary groups" }
            require(hex(status, "CapEff:") == 0L && hex(status, "CapBnd:") == 0L && hex(status, "CapAmb:") == 0L) {
                "isolated worker retains capabilities"
            }
            require(values(status, "NoNewPrivs:") == listOf(1L)) { "isolated worker lacks no-new-privileges" }
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/pid")) != Files.readSymbolicLink(Path.of("/proc/self/ns/pid"))) {
                "isolated worker shares the launcher PID namespace"
            }
            require(Files.readSymbolicLink(Path.of("/proc/$pid/ns/mnt")) != Files.readSymbolicLink(Path.of("/proc/self/ns/mnt"))) {
                "isolated worker shares the launcher mount namespace"
            }
            val innerStatus = Files.readAllLines(Path.of("/proc/$pid/root/proc/1/status"))
            require(values(innerStatus, "NSpid:").last() == 1L) { "isolated worker procfs is not mounted for its PID namespace" }
            return PortalIsolatedWorkerObservation(pid, 1, start)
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

        private const val HEX_RADIX = 16
    }
}
