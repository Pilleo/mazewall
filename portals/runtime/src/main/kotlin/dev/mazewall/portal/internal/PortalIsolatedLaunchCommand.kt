package dev.mazewall.portal.internal
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import dev.mazewall.portal.spi.PortalOpenFileLimit
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID

internal fun isolatedLaunchContract(): PortalLaunchContract =
    PortalLaunchContract(
        present = emptyMap(),
        absent = emptySet(),
        forbidden = emptySet(),
        preparationMode = PortalLaunchPreparationMode.ISOLATED,
    )

internal object PortalIsolatedLaunchCommand {
    internal const val NO_PERF_DATA_FLAG: String = "-XX:-UsePerfData"
    internal const val NO_CONTAINER_SUPPORT_FLAG: String = "-XX:-UseContainerSupport"
    internal const val DISABLE_ATTACH_FLAG: String = "-XX:+DisableAttachMechanism"
    internal const val DISABLE_DYNAMIC_AGENT_LOADING_FLAG: String = "-XX:-EnableDynamicAgentLoading"
    private val DEFAULT_BWRAP_PATH: Path = Path.of("/usr/bin/bwrap")
    internal val HARDENED_JVM_ARGS: List<String> =
        listOf(
            NO_PERF_DATA_FLAG,
            NO_CONTAINER_SUPPORT_FLAG,
            DISABLE_ATTACH_FLAG,
            DISABLE_DYNAMIC_AGENT_LOADING_FLAG,
        )

    internal fun defaultBwrapPath(): Path? = DEFAULT_BWRAP_PATH.takeIf { Files.isExecutable(it) }

    internal data class Options(
        val bwrapPath: Path? = defaultBwrapPath(),
        val preExecLandlock: Boolean = false,
    )

    fun build(
        javaPath: Path,
        unsharePath: Path,
        setprivPath: Path,
        entry: PortalIsolatedLauncherEntry,
        request: PortalIsolatedLaunchRequest,
        generation: PortalWorkerGeneration,
        credentials: PortalIsolatedWorkerCredentials,
        workerEndpoint: Path,
        launchId: UUID,
        options: Options = Options(),
    ): List<String> {
        val bwrapPath = options.bwrapPath
        val preExecLandlock = options.preExecLandlock
        require(request.launchContract == isolatedLaunchContract().identity) {
            "isolated launcher request has an unexpected launch contract"
        }
        require(request.resourceContract == entry.resourceContract.identity) {
            "isolated launcher request has an unexpected resource contract"
        }
        val resourceArguments =
            buildList {
                entry.workerProfile.resources.maxOpenFiles?.let {
                    add(PortalOpenFileLimit.ARGUMENT)
                    add(it.toString())
                }
                add("--require-cgroup")
            }
        val moduleSplit = PortalWorkerModulePath.partitionOrNull(entry.classpath)
        require(!preExecLandlock || moduleSplit != null) {
            "isolated pre-exec Landlock requires a split trusted JPMS module path"
        }
        val guestArgs =
            if (moduleSplit != null && moduleSplit.guestClasspath.isNotEmpty()) {
                listOf(
                    PortalWorkerArgs.GUEST_CLASSPATH,
                    moduleSplit.guestClasspath.joinToString(File.pathSeparator) { it.toString() },
                )
            } else {
                emptyList()
            }
        val preExecArgs = if (preExecLandlock) listOf(PortalWorkerArgs.PRE_EXEC_LANDLOCK) else emptyList()
        val workerArguments =
            listOf(workerEndpoint.toString()) +
                resourceArguments +
                listOf(
                    "--parent-session",
                    request.session,
                    "--parent-timeout-ms",
                    request.startupTimeoutMs.toString(),
                    "--launch-contract",
                    isolatedLaunchContract().argument(),
                    "--worker-generation",
                    "${generation.inputs}:${generation.manifests}:${generation.runtime}",
                    "--worker-group",
                    request.isolationGroup,
                    "--worker-bundle",
                    entry.workerBundle.toString(),
                    "--isolated-launch-id",
                    launchId.toString(),
                ) +
                preExecArgs +
                guestArgs
        val jvm =
            JvmChildProcess
                .commandLine(
                    JvmChildSpec(
                        mainClass = PortalWorkerModulePath.WORKER_MAIN_CLASS,
                        mainArgs = workerArguments,
                        maxHeap = entry.maxHeapBytes.toString(),
                        javaAgents = JavaAgentSelection.None,
                        enableNativeAccess = moduleSplit != null,
                        classpath = if (moduleSplit == null) entry.classpath.joinToString(File.pathSeparator) else null,
                        modulePath = moduleSplit?.modulePath.orEmpty(),
                        nativeAccessModules = if (moduleSplit != null) PortalWorkerModulePath.NATIVE_ACCESS_MODULES else emptyList(),
                        mainModule = if (moduleSplit != null) PortalWorkerModulePath.WORKER_MODULE else null,
                        extraJvmArgs = HARDENED_JVM_ARGS,
                    ),
                ).toMutableList()
                .also { it[0] = javaPath.toString() }
        return assembleWrapperCommand(setprivPath, unsharePath, bwrapPath, credentials, jvm)
    }

    private fun assembleWrapperCommand(
        setprivPath: Path,
        unsharePath: Path,
        bwrapPath: Path?,
        credentials: PortalIsolatedWorkerCredentials,
        jvm: List<String>,
    ): List<String> =
        buildList {
            add(setprivPath.toString())
            addAll(listOf("--pdeathsig", "KILL", "--"))
            add(unsharePath.toString())
            addAll(listOf("--fork", "--pid", "--ipc", "--net", "--mount-proc", "--propagation", "private", "--kill-child", "--"))
            bwrapPath?.let { bwrap ->
                add(bwrap.toString())
                addAll(
                    listOf(
                        "--as-pid-1",
                        "--dev-bind",
                        "/",
                        "/",
                        "--perms",
                        "0555",
                        "--size",
                        "4096",
                        "--tmpfs",
                        "/tmp",
                        "--",
                    ),
                )
            }
            add(setprivPath.toString())
            addAll(
                listOf(
                    "--reuid",
                    credentials.uid.toString(),
                    "--regid",
                    credentials.gid.toString(),
                    "--clear-groups",
                    "--bounding-set=-all",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--no-new-privs",
                    "--pdeathsig",
                    "KILL",
                    "--",
                ),
            )
            addAll(jvm)
        }
}
