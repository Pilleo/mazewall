package dev.mazewall.portal.internal
import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLaunchResult
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.portal.PortalClasspath
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Coordinates pre-exec Landlock worker spawning, JVM hardening arguments, and
 * kernel `SO_PEERCRED` verification for direct `:portals:runtime` workers.
 */
internal object PortalPreExecLauncher {
    private const val NO_PERF_DATA_FLAG = "-XX:-UsePerfData"
    private const val NO_CONTAINER_SUPPORT_FLAG = "-XX:-UseContainerSupport"
    private const val ACTIVE_PROCESSOR_COUNT_PREFIX = "-XX:ActiveProcessorCount="
    private const val JAVA_IO_TMPDIR_PREFIX = "-Djava.io.tmpdir="
    private const val JAVA_LIBRARY_PATH_PREFIX = "-Djava.library.path="

    fun resolvePreExecReadOnlyPaths(
        workerClasspath: String,
        workerBundle: Path? = null,
        extraReadOnlyPaths: Collection<Path> = emptyList(),
        verifiedAotCache: VerifiedAotCache? = null,
        javaHomeOverride: Path? = null,
    ): Set<Path> {
        val paths = LinkedHashSet<Path>()
        val javaHome = (javaHomeOverride ?: Path.of(System.getProperty("java.home"))).toRealPath()
        paths.add(javaHome)
        paths.addAll(PortalWorkerLaunchSecurity.resolveJavaHomeRuntimeConfigTargets(javaHome))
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
        if (verifiedAotCache != null) {
            paths.add(PortalAotCacheAttestation.verifyPinned(verifiedAotCache))
        }
        for (extra in extraReadOnlyPaths) {
            if (Files.exists(extra)) {
                paths.add(extra.toRealPath())
            }
        }
        return paths
    }

    fun validateWorkerJvmArgs(jvmArgs: List<String>) {
        dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
            .validateWorkerJvmArgs(jvmArgs, "hardened launch policy")
    }

    fun buildPreExecJvmArgs(
        extraJvmArgs: List<String>,
        defaultActiveProcessors: Int = Runtime.getRuntime().availableProcessors().coerceAtLeast(1),
        verifiedAotCache: VerifiedAotCache? = null,
    ): List<String> {
        validateWorkerJvmArgs(extraJvmArgs)
        val result = ArrayList<String>(extraJvmArgs.size + if (verifiedAotCache != null) 6 else 5)
        result.addAll(extraJvmArgs)
        result.add(NO_PERF_DATA_FLAG)
        result.add(NO_CONTAINER_SUPPORT_FLAG)
        result.add("-XX:+DisableAttachMechanism")
        result.add("-XX:-EnableDynamicAgentLoading")
        if (extraJvmArgs.none { it.startsWith(ACTIVE_PROCESSOR_COUNT_PREFIX) }) {
            result.add("$ACTIVE_PROCESSOR_COUNT_PREFIX$defaultActiveProcessors")
        }
        if (verifiedAotCache != null) {
            result.add("-XX:AOTCache=${verifiedAotCache.path}")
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
        brokerNativeLibraryDir: Path? = null,
    ): MaterializedLaunchContext {
        val builder = ProcessBuilder(command)
        preparation?.prepare(builder)
        val preparedCommand = java.util.List.copyOf(builder.command())
        require(preparedCommand == command) {
            "portal launch preparation must not modify the worker command line"
        }
        val builderEnv = builder.environment()
        dev.mazewall.portal.spi.PortalWorkerLaunchSecurity.ENV_JVM_INJECTION_VARS
            .forEach(builderEnv::remove)
        // Inject broker-owned LD_LIBRARY_PATH strictly AFTER stripping caller/host injection env vars.
        if (brokerNativeLibraryDir != null) {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(brokerNativeLibraryDir)
            builderEnv["LD_LIBRARY_PATH"] = brokerNativeLibraryDir.toString()
        }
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
        verifiedAotCache: VerifiedAotCache? = null,
        pinnedClasspathEntries: Map<Path, FileIdentity> = emptyMap(),
        nativeLibraryBundle: StagedNativeLibraryBundle? = null,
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
        nativeLibraryBundle?.let { bundle ->
            PortalNativeLibraryBundle.verifyPinnedStagingDir(bundle.stagingDir)
        }
        val modulePath = spec.modulePath.joinToString(File.pathSeparator) { it.toString() }
        // Inject broker-owned -Djava.library.path and -Djava.io.tmpdir strictly AFTER validateWorkerJvmArgs passes.
        val hardenedArgs =
            buildPreExecJvmArgs(spec.extraJvmArgs, verifiedAotCache = verifiedAotCache) +
                resolvedScratchDir?.let { listOf("$JAVA_IO_TMPDIR_PREFIX$it") }.orEmpty() +
                nativeLibraryBundle?.let { listOf("$JAVA_LIBRARY_PATH_PREFIX${it.stagingDir}") }.orEmpty()
        val mergedAddModules =
            (spec.addModules + nativeLibraryBundle?.adapterModules.orEmpty().map { it.moduleName }).distinct()
        val hardenedSpec = spec.copy(extraJvmArgs = hardenedArgs, addModules = mergedAddModules)
        val initialCommand = JvmChildProcess.commandLine(hardenedSpec)
        val readOnlyPaths =
            resolvePreExecReadOnlyPaths(
                workerClasspath = modulePath,
                workerBundle = workerBundle,
                extraReadOnlyPaths = extraReadOnlyPaths,
                verifiedAotCache = verifiedAotCache,
            )
        val context =
            materializeLaunchContext(
                command = initialCommand,
                preparation = preparation,
                brokerNativeLibraryDir = nativeLibraryBundle?.stagingDir,
            )
        val pinnedReadOnlyPaths = LinkedHashMap<Path, PathPin>()
        for ((pinnedPath, expectedIdentity) in pinnedClasspathEntries) {
            val verifiedPath = PortalClasspath.verifyPinnedFile(pinnedPath, expectedIdentity)
            pinnedReadOnlyPaths[verifiedPath] = PathPin.Pinned(expectedIdentity.dev, expectedIdentity.ino)
        }
        if (verifiedAotCache != null) {
            val verifiedPath = PortalAotCacheAttestation.verifyPinned(verifiedAotCache)
            pinnedReadOnlyPaths[verifiedPath] = PathPin.Pinned(verifiedAotCache.dev, verifiedAotCache.ino)
        }
        if (nativeLibraryBundle != null) {
            for (adapter in nativeLibraryBundle.adapterModules) {
                val verifiedAdapterPath = PortalClasspath.verifyPinnedFile(adapter.jarPath, adapter.identity)
                require(verifiedAdapterPath.parent == nativeLibraryBundle.stagingDir) {
                    "Verified native adapter module JAR must reside inside pinned staging directory: $verifiedAdapterPath"
                }
                pinnedReadOnlyPaths[verifiedAdapterPath] = adapter.pathPin
            }
            pinnedReadOnlyPaths.putAll(nativeLibraryBundle.stagedLibraries)
        }
        return PreExecLandlockLauncher.start(
            PreExecLandlockLaunchRequest(
                command = context.command,
                workingDir = context.workingDir,
                readOnlyPaths = readOnlyPaths,
                readWritePaths = resolvedScratchDir?.let(::setOf).orEmpty(),
                environment = context.environment,
                redirectErrorStream = true,
                logNewExec = logNewExec,
                pinnedReadOnlyPaths = pinnedReadOnlyPaths,
            ).withReadExecutePaths(nativeLibraryBundle?.readExecutePaths.orEmpty()),
        )
    }

    @OptIn(MazewallInternal::class)
    fun verifyDirectWorkerPeerCredentials(
        peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        expectedPid: Long,
    ) {
        dev.mazewall.portal.spi
            .verifyPortalPeerCredentials(LinuxNative.snapshot(), peer, expectedPid)
    }
}
