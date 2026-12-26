package io.mazewall.portal.internal
import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.portal.spi.PosixPathTrust
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Coordinates pre-exec Landlock worker spawning, JVM hardening arguments, and
 * kernel `SO_PEERCRED` verification for direct `:portals:runtime` workers.
 */
internal object PortalPreExecLauncher {
    private const val UNSIGNED_INT_MASK = 0xffff_ffffL
    private const val USE_PERF_DATA_FLAG = "-XX:+UsePerfData"
    private const val NO_PERF_DATA_FLAG = "-XX:-UsePerfData"
    private const val USE_CONTAINER_SUPPORT_FLAG = "-XX:+UseContainerSupport"
    private const val NO_CONTAINER_SUPPORT_FLAG = "-XX:-UseContainerSupport"
    private const val ACTIVE_PROCESSOR_COUNT_PREFIX = "-XX:ActiveProcessorCount="
    private const val MAZEWALL_PROP_PREFIX = "-Dio.mazewall."
    private const val IDLE_TIMEOUT_PROP_PREFIX = "-Dio.mazewall.portal.worker.idleTimeoutMs="
    private const val JAVA_IO_TMPDIR_PREFIX = "-Djava.io.tmpdir="

    private val EXACT_FORBIDDEN_JVM_ARGS: Set<String> =
        setOf(
            "-cp",
            "-classpath",
            "--class-path",
            "-p",
            "--module-path",
            "--upgrade-module-path",
        )

    private val ENV_JVM_INJECTION_VARS: List<String> =
        listOf(
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "LD_DEBUG",
            "LD_PROFILE",
            "GLIBC_TUNABLES",
        )

    private val FORBIDDEN_JVM_ARG_PREFIXES: List<String> =
        listOf(
            USE_PERF_DATA_FLAG,
            USE_CONTAINER_SUPPORT_FLAG,
            "-javaagent:",
            "-agentlib:",
            "-agentpath:",
            "-Xbootclasspath",
            "-XX:OnError=",
            "-XX:OnOutOfMemoryError=",
            "--patch-module",
            "--enable-native-access",
            "--illegal-native-access",
            "-XX:+EnableJVMCI",
            "-XX:+UseJVMCICompiler",
            "--class-path=",
            "@",
            "-Xrun",
            "-XX:Flags=",
            "-XX:FlagsFile=",
            "-Djava.system.class.loader=",
            JAVA_IO_TMPDIR_PREFIX,
            "-p=",
            "--module-path=",
            "--upgrade-module-path=",
            "-XX:SharedArchiveFile=",
            "-XX:ArchiveClassesAtExit=",
            "-XX:+UseAppCDS",
            "-XX:+EnableDynamicAgentLoading",
            "-XX:-DisableAttachMechanism",
            "-XX:+StartAttachListener",
        )

    fun resolvePreExecReadOnlyPaths(
        workerClasspath: String,
        workerBundle: Path? = null,
        extraReadOnlyPaths: Collection<Path> = emptyList(),
    ): Set<Path> {
        val paths = LinkedHashSet<Path>()
        val javaHome = Path.of(System.getProperty("java.home")).toRealPath()
        paths.add(javaHome)
        for (entry in workerClasspath.split(File.pathSeparatorChar)) {
            if (entry.isEmpty()) continue
            val candidate = Path.of(entry)
            if (Files.exists(candidate)) {
                paths.add(candidate.toRealPath())
            }
        }
        if (workerBundle != null && Files.exists(workerBundle)) {
            paths.add(workerBundle.toRealPath())
        }
        for (extra in extraReadOnlyPaths) {
            if (Files.exists(extra)) {
                paths.add(extra.toRealPath())
            }
        }
        return paths
    }

    fun validateWorkerJvmArgs(jvmArgs: List<String>) {
        for (arg in jvmArgs) {
            require(!isForbiddenJvmArg(arg)) {
                "Portal worker JVM argument is forbidden under hardened launch policy: $arg"
            }
        }
    }

    private fun isForbiddenJvmArg(arg: String): Boolean =
        FORBIDDEN_JVM_ARG_PREFIXES.any(arg::startsWith) ||
            arg in EXACT_FORBIDDEN_JVM_ARGS ||
            (arg.startsWith(MAZEWALL_PROP_PREFIX) && !arg.startsWith(IDLE_TIMEOUT_PROP_PREFIX))

    fun buildPreExecJvmArgs(
        extraJvmArgs: List<String>,
        defaultActiveProcessors: Int = Runtime.getRuntime().availableProcessors().coerceAtLeast(1),
    ): List<String> {
        validateWorkerJvmArgs(extraJvmArgs)
        val result = ArrayList<String>(extraJvmArgs.size + 3)
        result.addAll(extraJvmArgs)
        result.add(NO_PERF_DATA_FLAG)
        result.add(NO_CONTAINER_SUPPORT_FLAG)
        if (extraJvmArgs.none { it.startsWith(ACTIVE_PROCESSOR_COUNT_PREFIX) }) {
            result.add("$ACTIVE_PROCESSOR_COUNT_PREFIX$defaultActiveProcessors")
        }
        return result
    }

    internal data class MaterializedLaunchContext(
        val command: List<String>,
        val environment: Map<String, String>,
        val workingDir: Path,
    )

    fun materializeLaunchContext(
        command: List<String>,
        preparation: JvmLaunchPreparation?,
    ): MaterializedLaunchContext {
        val builder = ProcessBuilder(command)
        preparation?.prepare(builder)
        val preparedCommand = java.util.List.copyOf(builder.command())
        require(preparedCommand == command) {
            "portal launch preparation must not modify the worker command line"
        }
        val builderEnv = builder.environment()
        ENV_JVM_INJECTION_VARS.forEach(builderEnv::remove)
        val env = java.util.Map.copyOf(builderEnv)
        val workingDir = builder.directory()?.toPath() ?: Path.of(System.getProperty("user.dir"))
        return MaterializedLaunchContext(preparedCommand, env, workingDir)
    }

    fun startPreExecDirectWorker(
        spec: JvmChildSpec,
        preparation: JvmLaunchPreparation?,
        workerBundle: Path?,
        logNewExec: Boolean,
        extraReadOnlyPaths: Collection<Path> = emptyList(),
        scratchDir: Path? = null,
    ): PreExecLandlockLaunchResult {
        require(spec.modulePath.isNotEmpty()) {
            "pre-exec worker requires a valid JPMS modulePath"
        }
        require(spec.nativeAccessModules.none { it == "ALL-UNNAMED" }) {
            "pre-exec worker must not grant native access to ALL-UNNAMED"
        }
        val resolvedScratchDir =
            scratchDir?.let { candidate ->
                require(!Files.isSymbolicLink(candidate) && Files.isDirectory(candidate, LinkOption.NOFOLLOW_LINKS)) {
                    "portal scratch directory must be an existing non-symlink directory: $candidate"
                }
                candidate.toRealPath().also { real ->
                    require(real != real.root) { "portal scratch directory must not be filesystem root" }
                }
            }
        val modulePath = spec.modulePath.joinToString(File.pathSeparator) { it.toString() }
        val hardenedArgs =
            buildPreExecJvmArgs(spec.extraJvmArgs) +
                resolvedScratchDir?.let { listOf("$JAVA_IO_TMPDIR_PREFIX$it") }.orEmpty()
        val hardenedSpec = spec.copy(extraJvmArgs = hardenedArgs)
        val initialCommand = JvmChildProcess.commandLine(hardenedSpec)
        val readOnlyPaths = resolvePreExecReadOnlyPaths(modulePath, workerBundle, extraReadOnlyPaths)
        val context = materializeLaunchContext(initialCommand, preparation)
        return PreExecLandlockLauncher.start(
            PreExecLandlockLaunchRequest(
                command = context.command,
                workingDir = context.workingDir,
                readOnlyPaths = readOnlyPaths,
                readWritePaths = resolvedScratchDir?.let(::setOf).orEmpty(),
                environment = context.environment,
                redirectErrorStream = true,
                logNewExec = logNewExec,
            ),
        )
    }

    @OptIn(MazewallInternal::class)
    fun verifyDirectWorkerPeerCredentials(
        peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        expectedPid: Long,
    ) {
        val peerCred = UnixPeerCredentials.observe(LinuxNative.snapshot(), peer)
        val brokerUid = PosixPathTrust.currentUid() and UNSIGNED_INT_MASK
        val brokerGid = PosixPathTrust.currentGid() and UNSIGNED_INT_MASK
        require(peerCred.pid == expectedPid && peerCred.uid == brokerUid && peerCred.gid == brokerGid) {
            "portal worker peer credentials (${peerCred.pid}:${peerCred.uid}:${peerCred.gid}) " +
                "do not match spawned worker ($expectedPid:$brokerUid:$brokerGid)"
        }
    }
}
