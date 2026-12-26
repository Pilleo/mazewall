package io.mazewall.portal.internal
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalLaunchPreparationMode
import io.mazewall.portal.spi.PortalOpenFileLimit
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import java.io.File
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
    ): List<String> {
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
        val guestArgs =
            if (moduleSplit != null && moduleSplit.guestClasspath.isNotEmpty()) {
                listOf(
                    PortalWorkerArgs.GUEST_CLASSPATH,
                    moduleSplit.guestClasspath.joinToString(File.pathSeparator) { it.toString() },
                )
            } else {
                emptyList()
            }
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
                    ),
                ).toMutableList()
                .also { it[0] = javaPath.toString() }
        return buildList {
            add(setprivPath.toString())
            addAll(listOf("--pdeathsig", "KILL", "--"))
            add(unsharePath.toString())
            addAll(listOf("--fork", "--pid", "--mount-proc", "--propagation", "private", "--kill-child", "--"))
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
}
