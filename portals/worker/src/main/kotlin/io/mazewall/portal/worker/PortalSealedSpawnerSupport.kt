package io.mazewall.portal.worker

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalOpenFileLimit
import io.mazewall.portal.spi.PortalSealedGroupEntry
import io.mazewall.portal.spi.PortalSealedSpawnerRequest
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.RawPortalProtocol
import io.mazewall.portal.spi.RuntimePortalProtocol
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport

/** Validation, command construction, cgroup v2, scratch, and drain helpers for [PortalSealedSpawnerMain]. */
internal object PortalSealedSpawnerSupport {
    const val WORKER_EXIT_WAIT_MS: Long = 5_000L
    const val DRAIN_JOIN_TIMEOUT_MS: Long = 500L
    private const val MAX_STARTUP_TIMEOUT_MS = 600_000L
    private const val CGROUP_POLL_MS = 20L
    private const val CGROUP_RELEASE_TIMEOUT_MS = 2_000L
    private const val NANOS_PER_MILLI = 1_000_000L
    private const val WORKER_MODULE = "io.mazewall.portal.worker"
    private const val WORKER_MAIN = "io.mazewall.portal.worker.PortalWorkerMain"
    private const val NATIVE_ACCESS_MODULES = "io.mazewall.platform,io.mazewall.enforcer"
    private const val DRAIN_BUFFER_SIZE = 4096
    private val SESSION_REGEX = Regex("^[0-9a-f]{32}$")
    private val GENERATION_REGEX = Regex("^[0-9a-f]{64}:[0-9a-f]{64}:[0-9a-f]{64}$")

    private val FORBIDDEN_EXTRA_JVM_PREFIXES =
        listOf(
            "-cp",
            "-classpath",
            "--class-path",
            "-p",
            "--module-path",
            "--upgrade-module-path",
            "-javaagent:",
            "-agentlib:",
            "-agentpath:",
            "-Xbootclasspath",
            "-XX:+UsePerfData",
            "-XX:+UseContainerSupport",
            "-XX:+EnableJVMCI",
            "-XX:+UseJVMCICompiler",
            "-XX:-DisableAttachMechanism",
            "-XX:+EnableDynamicAgentLoading",
            "-XX:+StartAttachListener",
            "-XX:OnError=",
            "-XX:OnOutOfMemoryError=",
            "--patch-module",
            "--enable-native-access",
            "--illegal-native-access",
            "@",
            "-Djava.system.class.loader=",
            "-Djava.io.tmpdir=",
        )

    fun validateSealedGroup(group: PortalSealedGroupEntry) {
        group.extraJvmArgs.forEach { arg ->
            val forbidden =
                FORBIDDEN_EXTRA_JVM_PREFIXES.any(arg::startsWith) ||
                    (arg.startsWith("-Dio.mazewall.") && !arg.startsWith("-Dio.mazewall.portal.worker.idleTimeoutMs="))
            require(!forbidden) { "Forbidden JVM argument in sealed group '${group.groupId}': $arg" }
        }
        group.cgroupRoot?.let { rootRaw ->
            val root = Path.of(rootRaw)
            require(root.isAbsolute && !Files.isSymbolicLink(root) && Files.isDirectory(root, NOFOLLOW_LINKS)) {
                "cgroupRoot must be an absolute non-symlink directory: $rootRaw"
            }
            require(Files.getFileStore(root).type() == "cgroup2") {
                "cgroupRoot is not a cgroup v2 filesystem: $rootRaw"
            }
        }
        require(group.rawHandlerClassName == null || group.runtimeContractClassName == null) {
            "Group '${group.groupId}' cannot mix raw handler and runtime contract modes"
        }
    }

    fun validateSpawnRequest(request: PortalSealedSpawnerRequest.SpawnWorker): String? =
        when {
            !SESSION_REGEX.matches(request.parentSession) -> "Invalid parentSession format"
            request.startupTimeoutMs !in 1L..MAX_STARTUP_TIMEOUT_MS -> "startupTimeoutMs out of bounds"
            !GENERATION_REGEX.matches(request.workerGeneration) -> "Invalid workerGeneration format"
            else ->
                try {
                    val _ = PortalLaunchContract.fromArgument(request.launchContractArg)
                    null
                } catch (invalid: IllegalArgumentException) {
                    invalid.message ?: "Invalid launchContractArg"
                }
        }

    fun buildWorkerCommand(
        javaExecutable: String,
        group: PortalSealedGroupEntry,
        request: PortalSealedSpawnerRequest.SpawnWorker,
        scratchDir: Path? = null,
    ): List<String> =
        buildList {
            add(javaExecutable)
            add("-Xmx${group.maxHeapBytes}")
            add("-XX:-UsePerfData")
            add("-XX:-UseContainerSupport")
            add("-XX:+DisableAttachMechanism")
            group.activeProcessorCount?.let { add("-XX:ActiveProcessorCount=$it") }
            scratchDir?.let { add("-Djava.io.tmpdir=$it") }
            addAll(group.extraJvmArgs)
            add("--module-path")
            add(group.modulePath.joinToString(File.pathSeparator))
            add("--enable-native-access=$NATIVE_ACCESS_MODULES")
            add("--module")
            add("$WORKER_MODULE/$WORKER_MAIN")
            addAll(buildWorkerMainArgs(group, request))
        }

    private fun buildWorkerMainArgs(
        group: PortalSealedGroupEntry,
        request: PortalSealedSpawnerRequest.SpawnWorker,
    ): List<String> =
        buildList {
            add("inherited-fd:3")
            group.maxOpenFiles?.let {
                add(PortalOpenFileLimit.ARGUMENT)
                add(it.toString())
            }
            if (group.maxConcurrency > 1) {
                add(PortalWorkerArgs.WORKER_MAX_CONCURRENCY)
                add(group.maxConcurrency.toString())
            }
            add(PortalWorkerArgs.PARENT_SESSION)
            add(request.parentSession)
            add(PortalWorkerArgs.PARENT_TIMEOUT_MS)
            add(request.startupTimeoutMs.toString())
            add(PortalWorkerArgs.LAUNCH_CONTRACT)
            add(request.launchContractArg)
            add(PortalWorkerArgs.WORKER_GENERATION)
            add(request.workerGeneration)
            if (group.cgroupRoot != null) add(PortalWorkerArgs.REQUIRE_CGROUP)
            add(PortalWorkerArgs.PRE_EXEC_LANDLOCK)
            if (group.allowScratchFsWrites) add(PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES)
            add(PortalWorkerInheritedFd.ARG)
            add(PortalWorkerInheritedFd.EXPECTED_RAW_FD.toString())
            appendGroupModeArgs(group)
        }

    private fun MutableList<String>.appendGroupModeArgs(group: PortalSealedGroupEntry) {
        val rawHandler = group.rawHandlerClassName
        val runtimeContract = group.runtimeContractClassName
        when {
            rawHandler != null -> {
                add(RawPortalProtocol.RAW_HANDLER_ARG)
                add(rawHandler)
                add(RawPortalProtocol.RAW_CLASSPATH_ARG)
                add(group.guestClasspath.joinToString(File.pathSeparator))
            }
            runtimeContract != null -> {
                add(RuntimePortalProtocol.RUNTIME_CONTRACT_ARG)
                add(runtimeContract)
                add(RuntimePortalProtocol.RUNTIME_IMPL_ARG)
                add(requireNotNull(group.runtimeImplClassName))
                add(RuntimePortalProtocol.RUNTIME_SCHEMA_FINGERPRINT_ARG)
                add(requireNotNull(group.runtimeSchemaFingerprint))
                if (group.guestClasspath.isNotEmpty()) {
                    add(PortalWorkerArgs.GUEST_CLASSPATH)
                    add(group.guestClasspath.joinToString(File.pathSeparator))
                }
            }
            else -> {
                if (group.passWorkerGroup) {
                    add(PortalWorkerArgs.WORKER_GROUP)
                    add(group.groupId)
                }
                group.workerBundle?.let {
                    add(PortalWorkerArgs.WORKER_BUNDLE)
                    add(it)
                }
                if (group.guestClasspath.isNotEmpty()) {
                    add(PortalWorkerArgs.GUEST_CLASSPATH)
                    add(group.guestClasspath.joinToString(File.pathSeparator))
                }
            }
        }
    }

    fun buildReadOnlyPaths(
        javaHome: String,
        group: PortalSealedGroupEntry,
    ): Set<Path> =
        buildSet {
            add(Path.of(javaHome).toRealPath())
            group.modulePath.forEach { add(Path.of(it).toRealPath()) }
            group.guestClasspath.forEach { add(Path.of(it).toRealPath()) }
            group.workerBundle?.let { add(Path.of(it).toRealPath()) }
        }

    fun createScratchDir(handleId: Long): Path =
        Files
            .createTempDirectory(
                "mazewall-portal-scratch-$handleId-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
            ).toRealPath()

    fun createCgroupDir(
        root: Path,
        handleId: Long,
        group: PortalSealedGroupEntry,
    ): Path {
        val dir = Files.createDirectory(root.resolve("portal-spawner-$handleId"))
        return ResourceRetirement.runWithRollback(
            action = {
                group.memoryMaxBytes?.let { writeCgroupFile(dir.resolve("memory.max"), it.toString()) }
                val quota = group.cpuQuotaMicros
                val period = group.cpuPeriodMicros
                if (quota != null && period != null) {
                    writeCgroupFile(dir.resolve("cpu.max"), "$quota $period")
                }
                group.maxTasks?.let { writeCgroupFile(dir.resolve("pids.max"), it.toString()) }
                dir
            },
            rollback = { Files.deleteIfExists(dir) },
        )
    }

    fun attachPidToCgroup(
        cgroupDir: Path,
        pid: Long,
        maxTasks: Int?,
    ) {
        writeCgroupFile(cgroupDir.resolve("cgroup.procs"), pid.toString())
        if (maxTasks != null) {
            val rawCurrent = Files.readString(cgroupDir.resolve("pids.current"), StandardCharsets.UTF_8).trim()
            val current = rawCurrent.toIntOrNull()
            check(current != null && current in 1..maxTasks) {
                "Worker pids.current=$rawCurrent exceeded pids.max=$maxTasks"
            }
        }
    }

    fun removeCgroupDir(cgroupDir: Path) {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CGROUP_RELEASE_TIMEOUT_MS)
        val procs = cgroupDir.resolve("cgroup.procs")
        while (Files.exists(procs) && Files.readString(procs, StandardCharsets.UTF_8).isNotBlank()) {
            if (System.nanoTime() >= deadlineNanos) break
            LockSupport.parkNanos(CGROUP_POLL_MS * NANOS_PER_MILLI)
        }
        Files.deleteIfExists(cgroupDir)
    }

    private fun writeCgroupFile(
        path: Path,
        value: String,
    ) {
        Files.writeString(path, "$value\n", StandardCharsets.UTF_8, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
    }

    fun startBoundedOutputDrain(
        handleId: Long,
        process: Process,
    ): Thread =
        Thread.ofPlatform().daemon(true).name("portal-spawner-drain-$handleId").start {
            val buffer = ByteArray(DRAIN_BUFFER_SIZE)
            try {
                process.inputStream.use { input ->
                    while (input.read(buffer) >= 0) {
                        // Discard drained worker output to prevent 64 KiB pipe backpressure deadlocks.
                    }
                }
            } catch (_: IOException) {
                // Stream closed on worker termination.
            }
        }

    fun deleteTreeNoFollow(root: Path) {
        if (!Files.exists(root, NOFOLLOW_LINKS)) return
        Files.walkFileTree(
            root,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    Files.deleteIfExists(file)
                    return FileVisitResult.CONTINUE
                }

                override fun postVisitDirectory(
                    dir: Path,
                    exc: IOException?,
                ): FileVisitResult {
                    Files.deleteIfExists(dir)
                    return FileVisitResult.CONTINUE
                }
            },
        )
    }
}
