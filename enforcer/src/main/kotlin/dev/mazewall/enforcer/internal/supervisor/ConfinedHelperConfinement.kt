package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.OwnedProcFdReopen
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.helperValue
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.landlock.Landlock
import dev.mazewall.landlock.LandlockAbiProfile
import dev.mazewall.landlock.LandlockApplier
import dev.mazewall.landlock.LandlockFdOutcome
import dev.mazewall.landlock.LandlockRestrictOutcome
import dev.mazewall.landlock.LandlockRuleset
import dev.mazewall.landlock.RulesetState
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RuntimeSnapshot
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.DaemonSecurityAttestation
import dev.mazewall.seccomp.ProtectedProcessTarget
import dev.mazewall.seccomp.UserNotifDaemonRole
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

/** Child operation-thread roots; housekeeping threads never execute delegated application reads. */
internal class ConfinedHelperConfinement(
    private val native: NativeEngine,
    private val observations: HelperSecurityObservation,
    private val channelFd: Int,
    private val hostTarget: ProtectedProcessTarget? = null,
    private val extraAllowedFds: Set<Int> = emptySet(),
) : Retireable {
    private val roots = mutableListOf<SupervisorOwnedFd>()
    private val reopen = OwnedProcFdReopen(native) { Files.readAttributes(it, BasicFileAttributes::class.java) }
    private val proc = PreparedPath.open(Path.of("/proc/self/fd"), native)
    private var sealed = false

    /** Consumes the received descriptor even when its identity or content is rejected. */
    fun adopt(
        capability: HelperCapability,
        owner: SupervisorOwnedFd,
    ) {
        val _ = ResourceRetirement.runWithRollback({
            check(!sealed && capability.index == roots.size)
            check(observations.observeRoot(owner.handle) == capability.identity) { "Helper root identity mismatch" }
            if (capability.purpose == HelperPurpose.RuntimeSupport) observations.requireContent(owner.handle, capability.contentDigest)
            roots.add(owner)
        }, owner::retire)
    }

    fun seal(
        manifest: ConfinedManifest,
        deadline: ConfinedDeadline,
        recheckAncestry: () -> Unit,
    ) {
        check(!Thread.currentThread().isVirtual) { "Confined helper installation requires a platform thread" }
        check(!sealed && roots.size == manifest.capabilities.size)
        Class.forName(ContainedExecutors::class.java.name)
        val environment = InstallationEnvironment.capture()
        check(native is RuntimeSnapshot && environment.native.engineIdentity === native.engineIdentity && environment.fallback == Platform.FallbackBehavior.FAIL)
        val abi = environment.platform.capabilities.matrix.landlockAbiVersion
        val profile = requireLandlockProfile(abi)
        roots.zip(manifest.capabilities).forEach { (owner, capability) ->
            check(observations.observeRoot(owner.handle) == capability.identity)
            if (capability.purpose == HelperPurpose.RuntimeSupport) observations.requireContent(owner.handle, capability.contentDigest)
        }
        // Resolve the exact reopen/metadata/health path while all proc observations are still permitted.
        health(manifest)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val ruleset = when (val created = LandlockApplier.createRuleset(profile, profile.fullFsAccessMask(), native = native)) {
                    is LandlockFdOutcome.Ok -> created.fd
                    is LandlockFdOutcome.Err -> throw ConfinedHelperRejection(ConfinedRejectReason.Permission, created.errno)
                }
                SupervisorOwnedFd(ruleset, native.fileSystem).retireAfter {
                    val rules = LandlockRuleset<RulesetState.Building>(ruleset, native)
                    addRules(rules, manifest)
                    observations.requireRuntimeInventory(
                        manifest,
                        roots.map { owner -> owner.handle.value }.toSet() + setOf(proc.descriptor.value, channelFd, ruleset.value) + extraAllowedFds,
                        native,
                    )
                    recheckAncestry()
                    deadline.remainingNanos(ConfinedDeadline.now(native))
                    // Owner watching uses pidfd_open + epoll/poll (zero /proc/<ppid>/stat reads),
                    // so LANDLOCK_RESTRICT_SELF_TSYNC is required and enforced process-wide (ABI v8+).
                    when (val installed = LandlockApplier.enforce(rules, profile, processWide = true)) {
                        is LandlockRestrictOutcome.Ok -> Unit
                        is LandlockRestrictOutcome.Err -> throw ConfinedHelperRejection(ConfinedRejectReason.Permission, installed.errno)
                    }
                    // Lock PR_SET_DUMPABLE=0 strictly after recheckAncestry() so mutual /proc/<pid>/task/<tid>/ns/*
                    // observation never hits EACCES, then seal all sibling threads via TSYNC Seccomp + attestation.
                    DaemonSecurityAttestation.lockAndInstall(
                        engine = native,
                        arch = Arch.current(),
                        role = UserNotifDaemonRole.SocketHelperConfined,
                        hostTargetPid = hostTarget?.tgid,
                        hostTargetPgid = hostTarget?.pgid,
                        installReadOnlyLandlock = false,
                        lockNonDumpable = true,
                        verifyProcTaskStatus = false,
                    )
                }
            }
        }
        health(manifest)
        deadline.remainingNanos(ConfinedDeadline.now(native))
        sealed = true
    }

    private fun requireLandlockProfile(abi: Int): LandlockAbiProfile {
        val profile = LandlockAbiProfile(abi)
        check(profile.isSupported) { "Confined helper needs Landlock" }
        if (!profile.supportsTsync) {
            throw UnsupportedKernelFeatureException(
                "Confined helper Landlock requires ABI v${LandlockAbiProfile.ABI_TSYNC} (LANDLOCK_RESTRICT_SELF_TSYNC) " +
                    "for multi-threaded JVM confinement; kernel supports ABI v$abi.",
            )
        }
        return profile
    }

    context(arena: NativeArena)
    private fun addRules(
        rules: LandlockRuleset<RulesetState.Building>,
        manifest: ConfinedManifest,
    ) {
        roots.zip(manifest.capabilities).forEach { (owner, capability) ->
            val access = when (capability.purpose) {
                HelperPurpose.Application -> Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
                HelperPurpose.RuntimeSupport -> Landlock.LANDLOCK_ACCESS_FS_READ_FILE
                HelperPurpose.ApplicationWrite ->
                    Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
                        Landlock.LANDLOCK_ACCESS_FS_READ_DIR or
                        Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                        Landlock.LANDLOCK_ACCESS_FS_TRUNCATE
            }
            when (val added = Landlock.addRuleToRuleset(rules, FileDescriptor.withRole(owner.handle, FileDescriptorRole.OPath), access)) {
                Landlock.AddRuleResult.Success -> Unit
                is Landlock.AddRuleResult.Error -> throw ConfinedHelperRejection(ConfinedRejectReason.Permission, added.errno)
            }
        }
    }

    fun open(request: ConfinedReadRequest): SupervisorDescriptorResult {
        check(sealed)
        val root = roots[request.index]
        return when (request.purpose) {
            HelperPurpose.Application -> when (val pin = reopen.acquire(FileDescriptor.withRole(root.handle, FileDescriptorRole.OPath), request.suffix)) {
                is SupervisorDescriptorResult.Denied -> pin
                is SupervisorDescriptorResult.Opened -> pin.descriptor.produce { reopen.reopenRegular(pin.descriptor, SupervisorOwnedFd(proc.descriptor, native.fileSystem)) }
            }
            HelperPurpose.RuntimeSupport -> reopen.reopenRegular(root, SupervisorOwnedFd(proc.descriptor, native.fileSystem))
            HelperPurpose.ApplicationWrite ->
                reopen.openWrite(
                    FileDescriptor.withRole(root.handle, FileDescriptorRole.OPath),
                    request.suffix,
                    request.openFlags,
                    request.openMode,
                )
        }
    }

    private fun health(manifest: ConfinedManifest) {
        val supportIndex =
            manifest.capabilities.firstOrNull { it.purpose == HelperPurpose.RuntimeSupport }?.index
                ?: throw ConfinedHelperRejection(ConfinedRejectReason.Malformed, null)
        when (val result = reopen.reopenRegular(roots[supportIndex], SupervisorOwnedFd(proc.descriptor, native.fileSystem))) {
            is SupervisorDescriptorResult.Denied -> throw ConfinedHelperRejection(ConfinedRejectReason.Permission, result.errno)
            is SupervisorDescriptorResult.Opened -> result.descriptor.retireAfter { owner ->
                val _ = observations.observeReadable(owner.handle, native)
                NativeArena.ofConfined().use { arena ->
                    val buffer = arena.allocate(1)
                    check(native.memory.read(owner.handle, buffer, 1).helperValue("confined helper health read") == 1L) { "Empty helper health resource" }
                }
            }
        }
    }

    override fun retire() {
        val cleanup = ResourceRetirement()
        roots.asReversed().forEach { cleanup.attempt(it::retire) }
        cleanup.attempt(proc::retire)
        cleanup.finish()
    }
}
