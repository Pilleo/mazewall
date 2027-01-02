package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.internal.supervisor.ConfinedManifest
import dev.mazewall.enforcer.internal.supervisor.HelperAncestry
import dev.mazewall.enforcer.internal.supervisor.HelperCapability
import dev.mazewall.enforcer.internal.supervisor.HelperPurpose
import dev.mazewall.enforcer.internal.supervisor.SupervisorContext
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.internal.duplicateHelperResource
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

internal data class HelperBinding(
    val ownerPid: Pid,
    val ownerStartTicks: Long,
    val domainGeneration: Long,
    val resourceGeneration: String,
    val policyDigest: String,
)

internal enum class HelperSupportLifetime { Uncontrolled, NoWriters }

/** External reviewed expectations, not digests minted from the same capture being checked. */
internal data class ReviewedHelperSupport(
    val path: Path,
    val sha256: String,
)

internal data class LiveReadTarget(
    val purpose: HelperPurpose,
    val index: Int,
    val suffix: String,
)

private const val MAX_SUPPORT_FILES = 64
private const val MAX_LIVE_READ_SUFFIX_BYTES = 4095
private val SUPPORT_DIGEST = Regex("[a-f0-9]{64}")

internal class ReviewedHelperSupportRecipe private constructor(
    val entries: List<ReviewedHelperSupport>,
) {
    companion object {
        fun capture(support: List<ReviewedHelperSupport>): ReviewedHelperSupportRecipe {
            val entries = java.util.List.copyOf(support)
            require(entries.size in 1..MAX_SUPPORT_FILES && entries.map { it.path }.distinct().size == entries.size) {
                "Helper needs 1..64 distinct exact support files"
            }
            require(entries.all { SUPPORT_DIGEST.matches(it.sha256) }) { "Helper support requires reviewed SHA-256 expectations" }
            return ReviewedHelperSupportRecipe(entries)
        }
    }
}

/** Private preparation inputs; the runtime snapshots support membership before manager admission. */
internal data class ConfinedHelperConfiguration(
    val policy: CanonicalPolicyArtifact.Worker,
    val context: SupervisorContext,
    val support: List<ReviewedHelperSupport>,
    val lifetime: HelperSupportLifetime,
    val observations: HelperSecurityObservation,
)

/** Owns only separately acquired support pins; the existing resource owner keeps application roots. */
internal class PreparedHelperReadPlan private constructor(
    val manifest: ConfinedManifest,
    private val policy: CanonicalPolicyArtifact.Worker,
    private val resources: PreparedResourceSet,
    private val application: PreparedPath,
    private val support: List<Pair<PreparedPath, String>>,
    private val native: NativeEngine,
    internal val supportOwner: HelperSupportCapture? = null,
    private val writeApplication: PreparedPath? = null,
) : Retireable {
    val binding: HelperBinding get() = manifest.binding.owner
    internal val applicationRootPath: Path get() = application.resolved
    internal val writeRootPath: Path? get() = writeApplication?.resolved
    internal val protectedRootPaths: Set<Path> get() = setOfNotNull(application.resolved, writeApplication?.resolved)
    private val rwLock = ReentrantReadWriteLock()
    private var closed = false

    private fun allPins(): List<PreparedPath> = listOf(application) + support.map { it.first } + listOfNotNull(writeApplication)

    internal fun isClosedForTest(): Boolean = rwLock.read { closed }

    internal fun validateDescriptors() = rwLock.read { validateDescriptorsLocked() }

    private fun validateDescriptorsLocked() {
        validateOwners()
        allPins().zip(manifest.capabilities).forEach { (pin, capability) ->
            check(HelperSecurityObservation().observeRoot(pin.descriptor) == capability.identity) { "Helper descriptor differs from captured manifest" }
        }
    }

    fun validate() =
        rwLock.read {
            validateOwners()
            support.forEach { (pin, digest) ->
                check(PreparedResourceSet.contentDigest(pin) == digest) { "Reviewed helper support content changed: ${pin.requested}" }
                pin.validate()
            }
            allPins().zip(manifest.capabilities).forEach { (pin, capability) ->
                check(HelperSecurityObservation().observeRoot(pin.descriptor) == capability.identity) { "Helper descriptor differs from captured manifest" }
            }
        }

    private fun validateOwners() {
        check(!closed) { "Helper support owner has retired" }
        resources.requireSource(policy.definition, native)
        resources.validate()
        support.forEach { it.first.validate() }
        writeApplication?.validate()
    }

    fun duplicateForTransfer(index: Int): SupervisorOwnedFd =
        rwLock.read {
            require(index in manifest.capabilities.indices)
            val capability = manifest.capabilities[index]
            // Directory roots check descriptor identity only; each support root re-hashes its bytes right before transfer.
            val pin = when (capability.purpose) {
                HelperPurpose.Application -> {
                    validateDescriptorsLocked()
                    application
                }
                HelperPurpose.ApplicationWrite -> {
                    validateDescriptorsLocked()
                    checkNotNull(writeApplication) { "Write root missing for ApplicationWrite capability" }
                }
                HelperPurpose.RuntimeSupport -> {
                    validateOwners()
                    support[index - 1].first.also { supportPin ->
                        check(PreparedResourceSet.contentDigest(supportPin) == support[index - 1].second) { "Reviewed helper support content changed" }
                        supportPin.validate()
                        check(HelperSecurityObservation().observeRoot(supportPin.descriptor) == capability.identity)
                    }
                }
            }
            duplicateHelperResource(pin.descriptor, native)
        }

    fun duplicateForTransfer(native: NativeEngine): List<SupervisorOwnedFd> =
        rwLock.read {
            check(native === this.native) { "Helper transfer cannot switch native owner" }
            validate()
            val owned = mutableListOf<SupervisorOwnedFd>()
            ResourceRetirement.runWithRollback({
                allPins().forEach { path ->
                    owned.add(duplicateHelperResource(path.descriptor, native))
                }
                java.util.List.copyOf(owned)
            }, { retire(owned) })
        }

    fun resolveLiveRead(rawPath: String): LiveReadTarget? =
        rwLock.read {
            if (closed) return@read null
            val candidate = parseAbsoluteNoDotPath(rawPath) ?: return@read null
            resolveApplicationRead(candidate) ?: resolveSupportRead(candidate)
        }

    fun resolveLiveWrite(rawPath: String): LiveReadTarget? =
        rwLock.read {
            if (closed) {
                null
            } else {
                val writeRoot = writeApplication
                val candidate = parseAbsoluteNoDotPath(rawPath)
                if (writeRoot != null && candidate != null) resolveApplicationWrite(writeRoot, candidate) else null
            }
        }

    private fun resolveApplicationWrite(
        writeRoot: PreparedPath,
        candidate: Path,
    ): LiveReadTarget? {
        if (!candidate.startsWith(writeRoot.resolved) || candidate == writeRoot.resolved) return null
        if (!resources.allowsExplicitDirectoryWrite(candidate)) return null
        val suffix = writeRoot.resolved.relativize(candidate).toString()
        val suffixBytes = suffix.encodeToByteArray(throwOnInvalidSequence = true).size
        val validSuffix = suffixBytes in 1..MAX_LIVE_READ_SUFFIX_BYTES &&
            suffix.split('/').none { it.isEmpty() || it == "." || it == ".." || '\u0000' in it }
        return if (validSuffix) LiveReadTarget(HelperPurpose.ApplicationWrite, 1 + support.size, suffix) else null
    }

    private fun resolveApplicationRead(candidate: Path): LiveReadTarget? {
        if (!candidate.startsWith(application.resolved) || candidate == application.resolved) return null
        if (!resources.allowsExplicitDirectoryRead(candidate)) return null
        val suffix = application.resolved.relativize(candidate).toString()
        val suffixBytes = suffix.encodeToByteArray(throwOnInvalidSequence = true).size
        val validSuffix = suffixBytes in 1..MAX_LIVE_READ_SUFFIX_BYTES &&
            suffix.split('/').none { it.isEmpty() || it == "." || it == ".." || '\u0000' in it }
        return if (validSuffix) LiveReadTarget(HelperPurpose.Application, 0, suffix) else null
    }

    private fun resolveSupportRead(candidate: Path): LiveReadTarget? {
        val supportIndex = support.indexOfFirst { (pin, _) -> pin.resolved == candidate || pin.requested == candidate }
        return if (supportIndex >= 0) LiveReadTarget(HelperPurpose.RuntimeSupport, supportIndex + 1, ".") else null
    }

    private fun parseAbsoluteNoDotPath(rawPath: String): Path? {
        if (rawPath.isEmpty() || !rawPath.startsWith('/') || rawPath.endsWith('/') || '\u0000' in rawPath) return null
        if (rawPath.substring(1).split('/').any { it.isEmpty() || it == "." || it == ".." }) return null
        return try {
            Path.of(rawPath)
        } catch (_: java.nio.file.InvalidPathException) {
            null
        }
    }

    override fun retire() =
        rwLock.write {
            supportOwner?.requireCleanupActor()
            closed = true
            if (supportOwner == null) retire(support.map { it.first }) else supportOwner.close()
        }

    companion object {
        fun capture(
            policy: CanonicalPolicyArtifact.Worker,
            resources: PreparedResourceSet,
            binding: HelperBinding,
            support: List<ReviewedHelperSupport>,
            lifetime: HelperSupportLifetime,
            native: NativeEngine,
            ancestry: HelperAncestry,
            allowWriteTruncate: Boolean = true,
        ): PreparedHelperReadPlan = captureInternal(policy, resources, binding, support, lifetime, native, ancestry, null, allowWriteTruncate)

        internal fun captureOwned(
            policy: CanonicalPolicyArtifact.Worker,
            resources: PreparedResourceSet,
            binding: HelperBinding,
            support: List<ReviewedHelperSupport>,
            lifetime: HelperSupportLifetime,
            native: NativeEngine,
            ancestry: HelperAncestry,
            owner: HelperSupportCapture,
            allowWriteTruncate: Boolean = true,
        ): PreparedHelperReadPlan = captureInternal(policy, resources, binding, support, lifetime, native, ancestry, owner, allowWriteTruncate)

        private fun captureInternal(
            policy: CanonicalPolicyArtifact.Worker,
            resources: PreparedResourceSet,
            binding: HelperBinding,
            support: List<ReviewedHelperSupport>,
            lifetime: HelperSupportLifetime,
            native: NativeEngine,
            ancestry: HelperAncestry,
            owner: HelperSupportCapture?,
            allowWriteTruncate: Boolean = true,
        ): PreparedHelperReadPlan {
            require(lifetime == HelperSupportLifetime.NoWriters) { "Helper runtime support needs a controlled no-writer lifetime" }
            require(binding.ownerPid.value > 0 && binding.ownerStartTicks > 0 && binding.domainGeneration > 0)
            require(binding.resourceGeneration == resources.generation && SUPPORT_DIGEST.matches(binding.resourceGeneration)) { "Helper resource generation mismatch" }
            require(
                binding.policyDigest == HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(policy.toJson().toByteArray(Charsets.UTF_8))),
            ) { "Helper canonical policy binding mismatch" }
            requireReadRoutes(policy)
            resources.requireSource(policy.definition, native)
            resources.validate()
            val appGrant = selectAppReadGrant(resources)
            val writeGrant = selectWriteGrant(resources, appGrant)
            val recipe = validatedSupport(support)
            val owned = mutableListOf<PreparedPath>()
            val capture = {
                val pins = captureSupportPins(recipe, appGrant, resources, native, owner, owned)
                val observation = HelperSecurityObservation()
                val writeCapability =
                    writeGrant
                        ?.let { grant ->
                            listOf(
                                HelperCapability(
                                    index = 1 + pins.size,
                                    purpose = HelperPurpose.ApplicationWrite,
                                    identity = observation.observeRoot(grant.path.descriptor),
                                    contentDigest = "0".repeat(64),
                                    allowWriteTruncate = allowWriteTruncate,
                                ),
                            )
                        }.orEmpty()
                val capabilities =
                    listOf(HelperCapability(0, HelperPurpose.Application, observation.observeRoot(appGrant.path.descriptor), "0".repeat(64))) +
                        pins.mapIndexed { index, (pin, digest) -> HelperCapability(index + 1, HelperPurpose.RuntimeSupport, observation.observeRoot(pin.descriptor), digest) } +
                        writeCapability
                val manifest = ConfinedManifest.create(binding, ancestry, capabilities)
                PreparedHelperReadPlan(
                    manifest,
                    policy,
                    resources,
                    appGrant.path,
                    java.util.List.copyOf(pins),
                    native,
                    owner,
                    writeGrant?.path,
                ).also { it.validateDescriptors() }
            }
            return if (owner == null) ResourceRetirement.runWithRollback(capture, { retire(owned) }) else capture()
        }

        private fun selectAppReadGrant(resources: PreparedResourceSet): PreparedResourceSet.Grant {
            val app = resources.grants.filter { it.purpose == PreparedResourceSet.GrantPurpose.Explicit && it.read && it.path.directory }
            require(app.size == 1) { "Confined helper requires exactly one explicit application read directory" }
            val appGrant = app.single()
            requireNoAncestorGrant(resources, appGrant)
            return appGrant
        }

        private fun selectWriteGrant(
            resources: PreparedResourceSet,
            appGrant: PreparedResourceSet.Grant,
        ): PreparedResourceSet.Grant? {
            val writeDirs = resources.grants.filter { it.purpose == PreparedResourceSet.GrantPurpose.Explicit && it.write && it.path.directory }
            require(writeDirs.size <= 1) { "Confined helper supports at most one explicit application write directory" }
            val writeGrant = writeDirs.singleOrNull()
            if (writeGrant != null) {
                require(
                    !writeGrant.path.resolved.startsWith(appGrant.path.resolved) &&
                        !appGrant.path.resolved.startsWith(writeGrant.path.resolved),
                ) { "Application read and write roots must not overlap" }
                requireNoAncestorGrant(resources, writeGrant)
            }
            return writeGrant
        }

        private fun captureSupportPins(
            recipe: ReviewedHelperSupportRecipe,
            appGrant: PreparedResourceSet.Grant,
            resources: PreparedResourceSet,
            native: NativeEngine,
            owner: HelperSupportCapture?,
            owned: MutableList<PreparedPath>,
        ): List<Pair<PreparedPath, String>> =
            recipe.entries.map { expected ->
                val pin = (owner?.open(expected.path) ?: PreparedPath.open(expected.path, native)).also { owned.add(it) }
                require(!pin.directory && resources.allowsRead(pin.resolved)) { "Helper runtime support must be an authorized exact regular file" }
                require(!pin.resolved.startsWith(appGrant.path.resolved)) { "Application subtree cannot double as runtime support" }
                require(
                    resources.grants.none { grant ->
                        grant.write &&
                            (
                                grant.path.resolved == pin.resolved ||
                                    (grant.path.directory && pin.resolved.startsWith(grant.path.resolved)) ||
                                    Files.isSameFile(grant.path.descriptorPath(), pin.descriptorPath())
                                )
                    },
                ) { "Writable source grant contradicts helper runtime support" }
                require(owned.dropLast(1).none { Files.isSameFile(it.descriptorPath(), pin.descriptorPath()) }) { "Duplicate helper support object" }
                require(PreparedResourceSet.contentDigest(pin) == expected.sha256) { "Helper support differs from reviewed bytes" }
                pin to expected.sha256
            }

        private fun requireNoAncestorGrant(
            resources: PreparedResourceSet,
            appGrant: PreparedResourceSet.Grant,
        ) {
            val noAncestor =
                resources.grants.all { grant ->
                    grant === appGrant || !grant.path.directory || !appGrant.path.resolved.startsWith(grant.path.resolved)
                }
            require(noAncestor) { "Ancestor directory grant would expose protected application root to worker Landlock" }
        }

        private fun validatedSupport(support: List<ReviewedHelperSupport>): ReviewedHelperSupportRecipe {
            val reviewed = java.util.List.copyOf(support)
            require(
                reviewed.size in 1..MAX_SUPPORT_FILES &&
                    reviewed.map { it.path.toAbsolutePath().normalize() }.distinct().size == reviewed.size,
            ) { "Helper needs 1..64 distinct exact support files" }
            return ReviewedHelperSupportRecipe.capture(reviewed)
        }

        private fun requireReadRoutes(policy: CanonicalPolicyArtifact.Worker) {
            for (syscall in listOf(Syscall.OPEN, Syscall.OPENAT)) {
                val permitted = when (policy.definition.syscallActions[syscall] ?: policy.definition.defaultAction) {
                    SeccompAction.ACT_ALLOW, SeccompAction.ACT_LOG, SeccompAction.ACT_NOTIFY -> true
                    SeccompAction.ACT_KILL_PROCESS, SeccompAction.ACT_KILL_THREAD, SeccompAction.ACT_TRAP,
                    is SeccompAction.ACT_ERRNO, is SeccompAction.ACT_TRACE,
                    -> false
                }
                require(permitted) { "Helper read route $syscall is statically denied" }
            }
        }

        private fun retire(owners: List<Retireable>) {
            val cleanup = ResourceRetirement()
            owners.asReversed().forEach { owner -> cleanup.attempt(owner::retire) }
            cleanup.finish()
        }
    }
}
