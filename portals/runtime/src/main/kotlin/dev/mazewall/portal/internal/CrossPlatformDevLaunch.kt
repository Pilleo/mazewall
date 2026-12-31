// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCgroupUnavailableException
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalGrantRoots
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.PortalRecyclePolicy
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalScratchPolicy
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure-JDK owner-only (`0700`) temporary directory and short Unix socket path for
 * `PortalContainmentPolicy.CrossPlatformDevOnly` without Linux FFM syscalls.
 */
internal class CrossPlatformDevEndpoint private constructor(
    val dir: Path,
    val socketPath: Path,
) : Retireable {
    override fun retire() {
        activeDirs.remove(dir)
        val cleanup = ResourceRetirement()
        cleanup.attempt {
            if (Files.isDirectory(dir, NOFOLLOW_LINKS)) {
                Files.list(dir).use { entries ->
                    entries
                        .filter {
                            val name = it.fileName?.toString().orEmpty()
                            name.startsWith("dev-out-") && name.endsWith(".blob") && Files.isRegularFile(it, NOFOLLOW_LINKS)
                        }.forEach { file ->
                            val _ = Files.deleteIfExists(file)
                        }
                }
            }
        }
        cleanup.attempt {
            val _ = Files.deleteIfExists(socketPath)
        }
        cleanup.attempt {
            val _ = Files.deleteIfExists(dir)
        }
        cleanup.finish()
    }

    companion object {
        private const val DIR_PREFIX = "mzw-"
        private const val SOCKET_FILE_NAME = "p.sock"
        private val activeDirs: MutableSet<Path> = ConcurrentHashMap.newKeySet()

        fun isActiveDirectory(dir: Path): Boolean = dir in activeDirs

        fun create(): CrossPlatformDevEndpoint {
            val supportsPosix =
                FileSystems
                    .getDefault()
                    .supportedFileAttributeViews()
                    .contains("posix")
            val dir =
                if (supportsPosix) {
                    val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
                    Files.createTempDirectory(DIR_PREFIX, attrs)
                } else {
                    Files.createTempDirectory(DIR_PREFIX)
                }.toRealPath()
            activeDirs.add(dir)
            return CrossPlatformDevEndpoint(dir, dir.resolve(SOCKET_FILE_NAME))
        }
    }
}

/**
 * Spawns portal worker JVMs for [PortalContainmentPolicy.CrossPlatformDevOnly] (pure-JDK
 * `ProcessBuilder` with zero FFM/Landlock/Seccomp) and [PortalContainmentPolicy.LinuxContainerSeccompOnly]
 * (hardened JVM flags with `--seccomp-only` and no Landlock).
 */
internal object CrossPlatformDevLaunch {
    fun startDevUncontainedWorker(
        spec: JvmChildSpec,
        launcher: ProcessLauncher,
        launchProfile: PortalLaunchProfile,
        deadline: Deadline,
        active: () -> Boolean,
    ): PortalWorkerLaunchHandle {
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly)
        PortalMeasurementBudget(deadline, active).check()
        PortalWorkerLaunchSecurity.validateWorkerJvmArgs(launchProfile.jvmArgs, "dev uncontained launch policy")
        val delegate = launchProfile.preparation
        val sanitizedPreparation =
            JvmLaunchPreparation { builder ->
                delegate?.prepare(builder)
                val env = builder.environment()
                PortalWorkerLaunchSecurity.ENV_JVM_INJECTION_VARS.forEach(env::remove)
            }
        return DirectPortalWorkerLaunch(JvmChildProcess.start(launcher, spec, preparation = sanitizedPreparation))
    }

    fun startSeccompOnlyWorker(
        spec: JvmChildSpec,
        launcher: ProcessLauncher,
        launchProfile: PortalLaunchProfile,
        deadline: Deadline,
        active: () -> Boolean,
    ): PortalWorkerLaunchHandle =
        DirectPortalWorkerLaunch(
            ContainmentChildLaunch.startUnfiltered("Portal worker") {
                PortalMeasurementBudget(deadline, active).check()
                val hardenedArgs = PortalPreExecLauncher.buildPreExecJvmArgs(spec.extraJvmArgs)
                val hardenedSpec = spec.copy(extraJvmArgs = hardenedArgs)
                val delegate = launchProfile.preparation
                val sanitizedPreparation =
                    JvmLaunchPreparation { builder ->
                        delegate?.prepare(builder)
                        val env = builder.environment()
                        PortalWorkerLaunchSecurity.ENV_JVM_INJECTION_VARS.forEach(env::remove)
                    }
                JvmChildProcess.start(launcher, hardenedSpec, preparation = sanitizedPreparation)
            },
        )
}

@OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
internal fun validateBrokerConfiguration(
    limits: PortalRuntimeLimits,
    workerProfile: PortalWorkerProfile,
    cgroupRoot: Path?,
    grantRoots: PortalGrantRoots,
    policy: PortalBrokerPolicy,
    workerLaunch: PortalWorkerLaunch?,
    launchProfile: PortalLaunchProfile,
    preparationMode: PortalLaunchPreparationMode,
) {
    validateStatefulAndConcurrencyRules(limits, workerProfile, policy)
    policy.validateLaunchPolicy(
        hasWorkerLaunch = workerLaunch != null,
        hasIsolatedEndpoint = launchProfile.isolatedEndpoint != null,
        isStrictLaunch = preparationMode == PortalLaunchPreparationMode.STRICT,
        hasScopedGrantRoots = grantRoots.isScoped,
        hasSealedSpawner = launchProfile.sealedSpawnerOverride != null,
        hasCgroup = cgroupRoot != null || workerProfile.requiresCgroup,
        hasGrantRoots = !grantRoots.isEmpty,
        hasOpenFileLimit = workerProfile.resources.maxOpenFiles != null,
    )
    if (workerProfile.requiresCgroup && cgroupRoot == null && launchProfile.isolatedEndpoint == null) {
        throw PortalCgroupUnavailableException("limited portal worker profile requires a delegated cgroup root")
    }
    require(launchProfile.isolatedEndpoint == null || policy.audit == null) {
        "isolated portal launch does not support a broker-owned denial collector"
    }
    require(launchProfile.isolatedEndpoint == null || policy.scratchPolicy is PortalScratchPolicy.Disabled) {
        "isolated portal launch does not support ephemeral scratch directories"
    }
    require(launchProfile.sealedSpawnerOverride == null || policy.audit == null) { "sealed spawner does not support a denial collector" }
    require(launchProfile.sealedSpawnerOverride == null || policy.scratchPolicy is PortalScratchPolicy.Disabled) {
        "sealed spawner does not support broker ephemeral scratch"
    }
}

private fun validateStatefulAndConcurrencyRules(
    limits: PortalRuntimeLimits,
    workerProfile: PortalWorkerProfile,
    policy: PortalBrokerPolicy,
) {
    if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
        require(limits.workers == 1) { "stateful Portal groups require exactly one worker" }
        require(workerProfile.maxConcurrencyPerWorker == 1) { "stateful Portal groups do not support maxConcurrencyPerWorker > 1" }
        require(limits.recyclePolicy is PortalRecyclePolicy.Reuse) { "stateful Portal groups do not support non-Reuse recyclePolicy" }
        require(limits.standbyWorkers == 0) { "stateful Portal groups do not support standbyWorkers > 0" }
        require(limits.minWorkers > 0) { "stateful Portal groups do not support minWorkers == 0" }
    }
    if (workerProfile.maxConcurrencyPerWorker > 1) {
        require(limits.recyclePolicy is PortalRecyclePolicy.Reuse) { "maxConcurrencyPerWorker > 1 does not support non-Reuse recyclePolicy" }
        require(limits.minWorkers == limits.workers) { "multiplexed portal workers do not support elastic minWorkers < workers" }
    }
    if (policy.hasHandles) {
        require(limits.recyclePolicy !is PortalRecyclePolicy.OneShot) {
            "PortalRecyclePolicy.OneShot is incompatible with @PortalHandle contracts because handles require worker affinity across calls"
        }
    }
    require(policy.nativeImage == null || workerProfile.maxConcurrencyPerWorker == 1) { "native image portal workers do not support maxConcurrencyPerWorker > 1" }
}

internal fun rejectDuplicatePortalGrants(grants: List<Capability.ReadFd>) {
    if (grants.size <= 1) return
    val seen = Collections.newSetFromMap(IdentityHashMap<Capability.ReadFd, Boolean>())
    for (grant in grants) {
        if (!seen.add(grant)) {
            throw PortalCallException("duplicate Capability.ReadFd in portal call", PortalInvocationEvidence.NOT_STARTED)
        }
    }
}

internal fun executeWithPortalSnapshotResources(
    resources: PortalSnapshotResources,
    grants: List<Capability.ReadFd>,
    aborted: () -> Boolean,
    action: () -> ByteArray,
): ByteArray =
    ResourceRetirement.runWithCleanup(
        action = {
            duplicatePortalGrantsOrFailClosed(resources, grants, aborted)
            action()
        },
        cleanup = {
            attempt {
                val retirement = resources.retire()
                retirement.failure?.let { throw it }
                check(retirement.complete) { "failed to retire portal request grants" }
            }
        },
    )

private fun duplicatePortalGrantsOrFailClosed(
    resources: PortalSnapshotResources,
    grants: List<Capability.ReadFd>,
    aborted: () -> Boolean,
) {
    try {
        resources.duplicate(grants, aborted)
    } catch (unavailable: IllegalStateException) {
        throwGrantNotStarted(unavailable, "portal capability is unavailable")
    } catch (unavailable: dev.mazewall.platform.MazewallException) {
        throwGrantNotStarted(unavailable, "portal capability is unavailable")
    } catch (io: IOException) {
        throwGrantNotStarted(io, "portal capability admission failed")
    }
}

private fun throwGrantNotStarted(
    cause: Throwable,
    fallbackMessage: String,
): Nothing {
    throw PortalCallException(cause.message ?: fallbackMessage, PortalInvocationEvidence.NOT_STARTED, cause)
}
