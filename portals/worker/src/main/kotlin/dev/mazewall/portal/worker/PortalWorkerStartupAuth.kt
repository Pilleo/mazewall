package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalParentResources
import dev.mazewall.portal.spi.PortalWorkerGeneration
import java.io.File
import java.nio.file.Path
import java.util.UUID

internal object PortalWorkerStartupAuth {
    internal class ParentLaunchOptions(
        val timeoutMs: Long?,
        val launchContractArg: String?,
        val requireCgroup: Boolean,
        val isolatedLaunchId: UUID?,
        val expectedGeneration: String?,
    )

    internal class GenerationRequest(
        val group: String?,
        val bundle: Path?,
        val rawConfig: RawPortalWorkerConfig?,
        val expectedGeneration: String,
        val guestClasspath: List<Path>,
    )

    fun authorizeWithOptions(
        session: String,
        parent: ParentLaunchOptions,
        channel: PortalWorkerMain.WorkerStartupChannel,
        maxOpenFiles: Int?,
        preExecLandlock: Boolean,
        inheritedFd: Int?,
        hooks: PortalWorkerMain.StartupHooks,
        resolveGeneration: () -> PortalWorkerGeneration,
        devUncontained: Boolean = false,
    ): PortalWorkerMain.RequiredStartup {
        val deadline = Deadline.afterMillis(requireNotNull(parent.timeoutMs))
        hooks.publishPending()
        val launch = PortalLaunchContract.fromArgument(requireNotNull(parent.launchContractArg))
        val pid = hooks.currentPid()
        if (devUncontained) {
            launch.checkMarkers()
        } else {
            hooks.checkLaunch(launch, pid, preExecLandlock)
        }
        PortalWorkerInheritedFd.publishBootReadyIfInherited(inheritedFd, channel, session, pid, deadline)
        val authorization = channel.receiveControl(deadline)
        val resources =
            if (devUncontained) {
                require(!parent.requireCgroup && maxOpenFiles == null) {
                    "dev uncontained worker does not support cgroups or RLIMIT_NOFILE"
                }
                "none"
            } else {
                hooks.measureResources(pid, parent.requireCgroup, maxOpenFiles, preExecLandlock)
            }
        val permit =
            if (parent.isolatedLaunchId == null) {
                PortalParentAuthorization.accept(authorization, session, pid, launch.identity, resources)
            } else {
                PortalParentAuthorization.acceptIsolated(authorization, session, pid, launch.identity, resources, parent.isolatedLaunchId)
            }
        channel.configureTransportBounds(
            sendPayloadLimit = permit.maxResponseBytes,
            receivePayloadLimit = permit.maxRequestBytes,
            capabilityLimit = permit.maxCapabilities,
        )
        if (!preExecLandlock && !devUncontained) {
            channel.checkStartupDescriptors(launch)
        }
        channel.sendControl(permit.acknowledgement(), deadline)
        val generation = resolveGeneration()
        return PortalWorkerMain.RequiredStartup(
            session = session,
            pid = pid,
            generation = generation,
            launchIdentity = launch.identity,
            resources = resources,
            isolatedLaunch = permit.isolatedLaunch,
            deadline = deadline,
            maxResponseBytes = permit.maxResponseBytes,
            callbackLimits =
                PortalCallbackLimits(
                    maxCallbacksPerCall = permit.maxCallbacksPerCall,
                    maxCallbackRequestBytes = permit.maxCallbackRequestBytes,
                    maxCallbackResponseBytes = permit.maxCallbackResponseBytes,
                ),
        )
    }

    fun captureRuntimeGeneration(
        runtimeConfig: RuntimePortalWorkerConfig,
        expectedGeneration: String,
    ): PortalWorkerGeneration =
        RuntimePortalWorkerBootstrap
            .captureRequiredGeneration(
                PortalWorkerGuestClasspath.combineWithBootPath(emptyList()),
                runtimeConfig,
                PortalWorkerMain::class.java.classLoader,
            ).also { actual ->
                PortalWorkerMain.verifyWorkerGeneration(expectedGeneration, actual)
            }

    fun captureGenerationCore(
        request: GenerationRequest,
        classpath: String,
        classLoader: ClassLoader,
        loadManifests: (ClassLoader) -> List<PortalServiceManifest>,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> PortalWorkerGeneration,
        captureStandard: (String, Path?, List<PortalServiceManifest>) -> PortalWorkerGeneration,
        readGuestManifests: (String) -> List<PortalServiceManifest>,
    ): PortalWorkerGeneration {
        val effectiveClasspath =
            if (request.guestClasspath.isEmpty() || classpath != PortalWorkerGuestClasspath.combineWithBootPath(emptyList())) {
                classpath
            } else {
                PortalWorkerGuestClasspath.combineWithBootPath(request.guestClasspath)
            }
        val actual =
            if (request.rawConfig != null) {
                captureRaw(effectiveClasspath, request.rawConfig, classLoader)
            } else {
                val manifests =
                    (
                        if (request.guestClasspath.isNotEmpty()) {
                            readGuestManifests(request.guestClasspath.joinToString(File.pathSeparator) { it.toString() })
                        } else {
                            loadManifests(classLoader)
                        }
                    ).filter { request.group == null || it.isolationGroup == request.group }
                require(request.group == null || manifests.isNotEmpty()) { "required worker group has no real manifest" }
                captureStandard(effectiveClasspath, request.bundle, manifests)
            }
        PortalWorkerMain.verifyWorkerGeneration(request.expectedGeneration, actual)
        return actual
    }

    fun publishParentAuthPending() {
        println("MAZEWALL_PORTAL_PARENT_AUTH_PENDING")
        System.out.flush()
        check(!System.out.checkError()) { "parent startup diagnostic publication failed" }
    }

    fun verifyLaunchContract(
        launch: PortalLaunchContract,
        pid: Long,
        preExecLandlock: Boolean,
    ) {
        launch.checkMarkers()
        if (!preExecLandlock) {
            launch.checkDescriptors(pid)
            launch.checkStdio(pid)
        }
    }

    fun measureStartupResources(
        pid: Long,
        requireCgroup: Boolean,
        maxOpenFiles: Int?,
        preExecLandlock: Boolean,
    ): String =
        if (preExecLandlock) {
            PortalParentResources.measureWorkerPreExec(requireCgroup, maxOpenFiles)
        } else {
            PortalParentResources.measure(pid, requireCgroup, maxOpenFiles)
        }
}
