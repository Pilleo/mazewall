package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DirectPendingException
import io.mazewall.enforcer.api.execution.DirectUnknownException
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.execution.PreparedResolutionRetirement
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.ffi.enforcer.internal.DeploymentOrigin
import io.mazewall.ffi.enforcer.internal.ExplodedArtifact
import io.mazewall.ffi.enforcer.internal.ImplementationArtifact
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import java.lang.invoke.MethodType
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.CountDownLatch

/** Internal caller-owned grant capture; artifact and result publication are not implemented. */
internal class DirectResolutionCapture private constructor() : Retireable {
    internal sealed interface Retirement {
        data class Complete(
            val history: Throwable?,
        ) : Retirement

        data class Pending(
            val history: Throwable?,
        ) : Retirement

        data class Unknown(
            val history: Throwable,
        ) : Retirement

        data object Transferred : Retirement
    }

    internal sealed interface Phase {
        data object New : Phase

        class Resolving(
            val actor: Thread,
            var staged: Metadata? = null,
        ) : Phase

        sealed interface ClaimValidation {
            object None : ClaimValidation

            class InProgress(
                val actor: ClaimActor,
            ) : ClaimValidation

            class Validated(
                val actor: ClaimActor,
            ) : ClaimValidation
        }

        object RetainedSlots : Phase

        class Retained(
            val captured: Captured,
            val associated: PreparedOperationResources,
            var retirementRequested: Boolean = false,
            var claimValidation: ClaimValidation = ClaimValidation.None,
        ) : Phase

        class Claimed(
            val captured: Captured,
            val associated: PreparedOperationResources,
            val runtime: ManagedRuntime,
            val permit: DirectClaimPermit,
            var retirementReserved: Boolean = false,
        ) : Phase

        class Retiring(
            val actor: Thread,
            val claim: Claimed? = null,
        ) : Phase

        data class Complete(
            val transferred: Boolean = false,
        ) : Phase

        data class Unknown(
            val transferred: Boolean = false,
        ) : Phase
    }

    private val native = LinuxNative.snapshot()
    private val gate = Any()
    private val slots = mutableListOf<PreparedPath.DirectSlot>()
    private var phase: Phase = Phase.New
    private var history: Throwable? = null

    private var deliveredResolveError: Error? = null
    private var deliveredCleanupError: Error? = null
    private var retainedCleanupFailure: Throwable? = null
    private var retainedPreviousHistory: Throwable? = null
    private var validators = 0
    private var validatorsQuiescent = CountDownLatch(0)

    @Volatile
    internal var afterValidationPermit: () -> Unit = {}

    internal val nativeSnapshotForTest: io.mazewall.platform.engine.RuntimeSnapshot
        get() = native

    internal val retainedPreviousHistoryForTest: Throwable?
        get() = synchronized(gate) { retainedPreviousHistory }

    internal val retainedCleanupFailureForTest: Throwable?
        get() = synchronized(gate) { retainedCleanupFailure }

    internal class Metadata(
        val runtime: RuntimeProfile,
        val definition: PolicyDefinition<*>,
        val strict: Boolean,
        val policyJson: String,
        val implementation: Class<*>,
        val sha256: String,
        val generation: String,
    )

    internal class Captured(
        val resources: PreparedResourceSet,
        val implementation: Class<*>?,
        val root: PreparedPath?,
        val entries: Map<String, PreparedPath>?,
        val definition: PolicyDefinition<*>,
        val strict: Boolean,
    )

    internal fun capturedForTest(): Captured? =
        synchronized(gate) {
            when (val current = phase) {
                is Phase.Retained -> current.captured
                is Phase.Claimed -> current.captured
                is Phase.Retiring -> current.claim?.captured
                Phase.New, is Phase.Resolving, Phase.RetainedSlots, is Phase.Complete, is Phase.Unknown -> null
            }
        }

    internal fun claimedPermitForTest(): DirectClaimPermit? =
        synchronized(gate) {
            when (val current = phase) {
                is Phase.Claimed -> current.permit
                is Phase.Retiring -> current.claim?.permit
                Phase.New, is Phase.Resolving, Phase.RetainedSlots, is Phase.Retained, is Phase.Complete, is Phase.Unknown -> null
            }
        }

    internal fun runtimeRetirementReservedForTest(): Boolean =
        synchronized(gate) {
            val current = phase
            current is Phase.Claimed && current.retirementReserved
        }

    fun prepare(
        runtime: RuntimeProfile,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        implementation: Class<*>,
        strict: Set<Path>,
    ): PreparedOperationResources {
        requirePlatformThread()
        require(policy.allowMmapExec == runtime.allowsExecutableMappings)
        synchronized(gate) {
            check(phase is Phase.New)
            phase = Phase.Resolving(Thread.currentThread())
        }
        return ResourceRetirement.runWithCleanup(
            action = {
                val data = captureBody(policy.definition, strict, implementation)
                val root = checkNotNull(data.root)
                val artifact = ImplementationArtifact.metadataDirect(implementation, root, data.entries)
                val generation = resourceGeneration(data.resources.generation, artifact.second, implementation, artifact.first)
                val metadata = Metadata(runtime, data.definition, data.strict, CanonicalPolicyArtifact.worker(runtime, policy).toJson(), implementation, artifact.first, generation)
                synchronized(gate) {
                    val current = phase as? Phase.Resolving
                    check(current != null && current.actor === Thread.currentThread())
                    current.staged = metadata
                }
                val result = PreparedOperationResources.direct(this, metadata)
                synchronized(gate) {
                    val current = phase as? Phase.Resolving
                    check(current != null && current.actor === Thread.currentThread() && current.staged === metadata)
                    phase = Phase.Retained(captured = data, associated = result)
                }
                result
            },
            cleanup = {
                synchronized(gate) {
                    failure?.let {
                        history = it
                        deliveredResolveError = it as? Error
                    }
                    if (phase is Phase.Resolving) {
                        phase = Phase.RetainedSlots
                    }
                }
            },
        )
    }

    fun permitsPublication(metadata: Metadata): Boolean =
        synchronized(gate) {
            val current = phase
            current is Phase.Resolving && current.actor === Thread.currentThread() && current.staged === metadata
        }

    fun attachDirectPermit(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
    ): Boolean =
        synchronized(gate) {
            val current = phase as? Phase.Retained ?: return@synchronized false
            val validated = current.claimValidation as? Phase.ClaimValidation.Validated ?: return@synchronized false
            val data = current.captured
            if (current.retirementRequested ||
                current.associated !== result ||
                !matchesValidatedClaim(validated.actor, permit) ||
                !runtime.matchesDirectPermitLocked(permit, result, DirectClaimAction.CLAIM)
            ) {
                false
            } else {
                phase = Phase.Claimed(data, result, runtime, permit)
                true
            }
        }

    fun beginDirectValidation(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
        engine: io.mazewall.platform.engine.RuntimeSnapshot,
    ): Boolean =
        synchronized(gate) {
            val current = phase as? Phase.Retained ?: return@synchronized false
            if (current.retirementRequested ||
                current.associated !== result ||
                current.claimValidation !== Phase.ClaimValidation.None ||
                native.engineIdentity !== engine.engineIdentity ||
                !runtime.matchesDirectPermitLocked(permit, result, DirectClaimAction.CLAIM)
            ) {
                false
            } else {
                if (validators++ == 0) validatorsQuiescent = CountDownLatch(1)
                current.claimValidation = Phase.ClaimValidation.InProgress(ClaimActor(Thread.currentThread(), permit))
                true
            }
        }

    fun matchesDirectResources(
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
        resources: PreparedResourceSet,
    ): Boolean =
        synchronized(gate) {
            val current = phase
            current is Phase.Claimed && current.permit === permit && current.associated === result && current.captured.resources === resources
        }

    fun requireDirectSource(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
        resources: PreparedResourceSet,
    ) {
        check(runtime.matchesDirectPermit(permit, result, DirectClaimAction.PREPARE_LANDLOCK))
        val data = synchronized(gate) {
            val current = phase as? Phase.Claimed
            check(current != null && current.runtime === runtime && current.permit === permit && current.associated === result && current.captured.resources === resources)
            current.captured
        }
        resources.requireSource(data.definition, native)
    }

    fun allocateDirectLandlock(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
        environment: io.mazewall.enforcer.api.InstallationEnvironment,
    ): io.mazewall.landlock.PreparedLandlock {
        check(runtime.matchesDirectPermit(permit, result, DirectClaimAction.ALLOCATE_LANDLOCK))
        val resources = synchronized(gate) {
            val current = phase as? Phase.Claimed
            check(current != null && current.permit === permit && current.runtime === runtime && current.associated === result)
            current.captured.resources
        }
        return io.mazewall.landlock.PreparedLandlock
            .allocateDirect(resources, environment, runtime, permit, result)
    }

    fun validate(result: PreparedOperationResources) {
        val data = synchronized(gate) {
            val resolved = checkNotNull(validationCaptureFor(phase, result))
            if (validators++ == 0) validatorsQuiescent = CountDownLatch(1)
            resolved
        }
        try {
            afterValidationPermit()
            data.resources.validate()
            ImplementationArtifact.verifyDirect(checkNotNull(data.implementation), checkNotNull(data.root), data.entries)
            val current = ImplementationArtifact.metadataDirect(data.implementation, data.root, data.entries)
            check(current.first == result.implementationSha256)
            check(resourceGeneration(data.resources.generation, current.second, data.implementation, current.first) == result.resourceGeneration)
        } finally {
            synchronized(gate) {
                if (--validators == 0) validatorsQuiescent.countDown()
            }
        }
    }

    fun claimDirect(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        result: PreparedOperationResources,
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: io.mazewall.platform.engine.RuntimeSnapshot,
        abi: Int,
    ) {
        check(runtime.beginDirectValidation(permit, result, binding, policy, engine, abi))
        try {
            val data = synchronized(gate) { DirectClaimValidation.requireActiveData(phase, permit) }
            result.validateDirectClaim(binding, policy, abi)
            afterValidationPermit()
            check(runtime.matchesDirectClaim(permit, result, binding, policy, engine, abi))
            data.resources.validate()
            check(runtime.matchesDirectClaim(permit, result, binding, policy, engine, abi))
            val implementation = checkNotNull(data.implementation)
            val root = checkNotNull(data.root)
            ImplementationArtifact.verifyDirect(implementation, root, data.entries)
            check(runtime.matchesDirectClaim(permit, result, binding, policy, engine, abi))
            val currentMeta = ImplementationArtifact.metadataDirect(implementation, root, data.entries)
            check(currentMeta.first == result.implementationSha256 && resourceGeneration(data.resources.generation, currentMeta.second, implementation, currentMeta.first) == result.resourceGeneration)
            val declaring = resolveBoundMethodDeclaringClass(binding, implementation)
            require(declaring.classLoader === implementation.classLoader && DeploymentOrigin.of(declaring) == DeploymentOrigin.of(implementation))
            check(runtime.matchesDirectClaim(permit, result, binding, policy, engine, abi))
            ImplementationArtifact.verifyDirect(declaring, root, data.entries)
            synchronized(gate) {
                val current = phase as? Phase.Retained
                val active = (current?.claimValidation as? Phase.ClaimValidation.InProgress)?.actor
                check(current != null && !current.retirementRequested && current.associated === result && active != null && matchesValidatedClaim(active, permit))
                current.claimValidation = Phase.ClaimValidation.Validated(active)
            }
            check(runtime.attachDirectPermit(permit, result)) { "Direct claim is no longer available" }
        } finally {
            synchronized(gate) {
                DirectClaimValidation.release(phase, permit)
                if (--validators == 0) validatorsQuiescent.countDown()
            }
        }
    }

    private object DirectClaimValidation {
        fun requireActiveData(
            phase: Phase,
            permit: DirectClaimPermit,
        ): Captured {
            val current = phase as? Phase.Retained
            val active = (current?.claimValidation as? Phase.ClaimValidation.InProgress)?.actor
            check(current != null && active != null && active.thread === Thread.currentThread() && active.permit === permit)
            return current.captured
        }

        fun release(
            phase: Phase,
            permit: DirectClaimPermit,
        ) {
            if (phase is Phase.Retained) {
                val actor = when (val validation = phase.claimValidation) {
                    is Phase.ClaimValidation.InProgress -> validation.actor
                    is Phase.ClaimValidation.Validated -> validation.actor
                    Phase.ClaimValidation.None -> null
                }
                check(actor != null && actor.thread === Thread.currentThread() && actor.permit === permit)
                phase.claimValidation = Phase.ClaimValidation.None
            }
        }
    }

    fun awaitDirectValidators(
        result: PreparedOperationResources,
        action: DirectClaimAction,
    ) {
        check(action == DirectClaimAction.ROLLBACK_RULESET || action == DirectClaimAction.RETIRE_DOMAIN)
        val claim = synchronized(gate) {
            val current = phase as? Phase.Claimed
            check(current != null && current.associated === result)
            current
        }
        check(claim.runtime.matchesDirectPermit(claim.permit, result, action))
        var interrupted = false
        while (true) {
            val latch = synchronized(gate) {
                check(phase === claim)
                claim.retirementReserved = true
                if (validators == 0) null else validatorsQuiescent
            } ?: break
            try {
                latch.await()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    fun retireDirect(
        result: PreparedOperationResources,
        action: DirectClaimAction,
    ) {
        check(action == DirectClaimAction.ROLLBACK_RULESET || action == DirectClaimAction.RETIRE_DOMAIN)
        val claim = synchronized(gate) {
            val current = phase as? Phase.Claimed
            check(current != null && current.associated === result)
            current
        }
        check(claim.runtime.matchesDirectCarrierRetirement(claim.permit, result, action))
        synchronized(gate) {
            check(phase === claim && validators == 0)
            phase = Phase.Retiring(Thread.currentThread(), claim)
        }
        var cleanupFailure: Throwable? = null
        for (slot in slots.asReversed()) {
            if (!claim.runtime.matchesDirectCarrierRetirement(claim.permit, result, action)) {
                failDirectRetirement(claim, cleanupFailure)
            }
            val observed = slot.closeOwned() ?: continue
            cleanupFailure = CleanupFailures.merge(cleanupFailure, observed.cause)
        }
        if (cleanupFailure != null) {
            failDirectRetirement(claim, cleanupFailure)
        }
        synchronized(gate) {
            phase = Phase.Complete(transferred = true)
        }
    }

    private fun failDirectRetirement(
        claim: Phase.Claimed,
        cleanupFailure: Throwable?,
    ): Nothing {
        if (cleanupFailure != null) {
            recordDirectRetireFailure(cleanupFailure)
            throw cleanupFailure
        }
        synchronized(gate) {
            phase = claim
        }
        throw DirectPendingException()
    }

    private fun recordDirectRetireFailure(failure: Throwable) {
        val previous = synchronized(gate) { history }
        val merged = CleanupFailures.merge(previous, failure)
        synchronized(gate) {
            history = merged
            phase = Phase.Unknown(transferred = true)
        }
    }

    fun requireDirectRetirementReady(
        result: PreparedOperationResources,
        action: DirectClaimAction,
    ) {
        check(action == DirectClaimAction.ROLLBACK_RULESET || action == DirectClaimAction.RETIRE_DOMAIN)
        val claim = synchronized(gate) {
            val current = phase as? Phase.Claimed
            check(current != null && current.associated === result)
            current
        }
        check(claim.runtime.matchesDirectCarrierRetirement(claim.permit, result, action))
        synchronized(gate) { check(phase === claim && validators == 0) }
    }

    fun directRetirementPending(result: PreparedOperationResources): Boolean =
        synchronized(gate) {
            val current = phase
            current is Phase.Claimed && current.associated === result && current.retirementReserved
        }

    fun capture(
        policy: PolicyDefinition<*>,
        strict: Set<Path>,
    ) = capture(policy, strict, null)

    fun capture(
        policy: PolicyDefinition<*>,
        strict: Set<Path>,
        implementation: Class<*>?,
    ) {
        synchronized(gate) {
            check(phase is Phase.New)
            phase = Phase.Resolving(Thread.currentThread())
        }
        val _ = ResourceRetirement.runWithCleanup(
            action = { captureBody(policy, strict, implementation) },
            cleanup = {
                synchronized(gate) {
                    failure?.let {
                        history = it
                        deliveredResolveError = it as? Error
                    }
                    phase = Phase.RetainedSlots
                }
            },
        )
    }

    private fun captureBody(
        policy: PolicyDefinition<*>,
        strict: Set<Path>,
        implementation: Class<*>?,
    ): Captured {
            val frozen = policy.frozenCopy()
            require(frozen.enforceLandlock)
            if (implementation != null) require(frozen.enforceFilesystemLandlock)
            val planned = PreparedResourceSet.planPaths(frozen)
            val strictCopy = java.util.Set
                .copyOf(strict)
                .toList()
            val explicit = planned.explicitPaths.map { path ->
                PreparedResourceSet.Grant(open(path), path in planned.reads, path in planned.writes, path in planned.executes, PreparedResourceSet.GrantPurpose.Explicit)
            }
            val strictPaths = strictCopy.map { open(it) }
            PreparedResourceSet.validateDirect(frozen, explicit, strictPaths)
            val automatic = planned.runtimePaths.map { path ->
                PreparedResourceSet.Grant(open(path), true, false, true, PreparedResourceSet.GrantPurpose.AutomaticRuntime)
            }
            val resources = PreparedResourceSet.buildDirect(frozen, native, explicit, strictPaths, automatic)
            var root: PreparedPath? = null
            var entries: Map<String, PreparedPath>? = null
            if (implementation != null) {
                val origin = DeploymentOrigin.of(implementation)
                root = open(origin.requested)
                ImplementationArtifact.validateRootDirect(implementation, root)
                entries = if (root.directory) {
                    require(resources.allowsExplicitDirectoryRead(root.resolved))
                    ExplodedArtifact.list(root.resolved).mapValues { (_, path) ->
                        open(path).also { require(it.resolved == path) }
                    }
                } else {
                    null
                }
                ImplementationArtifact.verifyDirect(implementation, root, entries)
                require(resources.allowsRead(root.resolved))
            }
            return Captured(resources, implementation, root, entries, frozen, strictCopy.isNotEmpty())
    }

    private fun open(path: Path): PreparedPath {
        val slot = synchronized(gate) {
            val current = phase
            check(current is Phase.Resolving && current.actor === Thread.currentThread())
            PreparedPath.DirectSlot(this, native, path).also { slots.add(it) }
        }
        return slot.open()
    }

    fun permits(
        slot: PreparedPath.DirectSlot,
        source: NativeEngine,
        cleanup: Boolean,
    ): Boolean =
        synchronized(gate) {
            val current = phase
            val allowedActor = if (cleanup) {
                current is Phase.Retiring && current.actor === Thread.currentThread()
            } else {
                current is Phase.Resolving && current.actor === Thread.currentThread()
            }
            source === native && allowedActor && slots.any { it === slot }
        }

    fun retirementSnapshot(): PreparedResolutionRetirement {
        var observedPhase: Phase
        var observedHistory: Throwable?
        synchronized(gate) {
            observedPhase = phase
            observedHistory = history
        }
        return retirementSnapshotFrom(observedPhase, observedHistory)
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record Unknown state on failure-merge errors before rethrowing fatal/bookkeeping failure.
    fun retireWithResult(): Retirement {
        val immediate = reserveRetirement()
        if (immediate != null) return immediate
        var cleanupFailure: Throwable? = null
        for (slot in slots.asReversed()) {
            val observed = slot.closeOwned() ?: continue
            cleanupFailure = try {
                CleanupFailures.merge(cleanupFailure, observed.cause)
            } catch (bookkeepingFailure: Throwable) {
                throwRetireBookkeepingFailure(observed.cause, bookkeepingFailure)
            }
        }
        if (cleanupFailure != null) {
            return finalizeRetireFailure(cleanupFailure)
        }
        return synchronized(gate) {
            phase = Phase.Complete(transferred = false)
            Retirement.Complete(history)
        }
    }

    private fun throwRetireBookkeepingFailure(
        observedCause: Throwable,
        bookkeepingFailure: Throwable,
    ): Nothing {
        val previous = synchronized(gate) { history }
        val fatal = recordRetireFailure(previous, observedCause)
        throw fatal ?: bookkeepingFailure
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserves undelivered fatal Error over failure-merge bookkeeping throws after Unknown state is recorded.
    private fun finalizeRetireFailure(cleanupFailure: Throwable): Retirement.Unknown {
        val previous = synchronized(gate) { history }
        val fatal = recordRetireFailure(previous, cleanupFailure)
        val saved = try {
            CleanupFailures.merge(previous, cleanupFailure)
        } catch (bookkeepingFailure: Throwable) {
            throw fatal ?: bookkeepingFailure
        }
        if (fatal != null) throw fatal
        return Retirement.Unknown(saved)
    }

    private fun reserveRetirement(): Retirement? =
        synchronized(gate) {
            when (val current = phase) {
                Phase.New -> {
                    phase = Phase.Complete(transferred = false)
                    Retirement.Complete(history)
                }
                is Phase.Resolving -> Retirement.Pending(history)
                is Phase.Retiring -> if (current.claim != null) Retirement.Transferred else Retirement.Pending(history)
                is Phase.Claimed -> Retirement.Transferred
                is Phase.Complete -> if (current.transferred) Retirement.Transferred else Retirement.Complete(history)
                is Phase.Unknown -> if (current.transferred) Retirement.Transferred else Retirement.Unknown(checkNotNull(history))
                Phase.RetainedSlots -> {
                    phase = Phase.Retiring(Thread.currentThread())
                    null
                }
                is Phase.Retained -> reserveRetainedRetirement(current, validators, history) { phase = Phase.Retiring(Thread.currentThread()) }
            }
        }

    private fun recordRetireFailure(
        previous: Throwable?,
        failure: Throwable,
    ): Error? {
        val fatal = failure as? Error
        val primary = if (previous == null || (fatal != null && previous !is Error)) failure else previous
        var deliverFatal: Error? = null
        synchronized(gate) {
            history = primary
            retainedPreviousHistory = previous
            retainedCleanupFailure = failure
            if (fatal != null && fatal !== deliveredResolveError && fatal !== deliveredCleanupError) {
                deliveredCleanupError = fatal
                deliverFatal = fatal
            }
            phase = Phase.Unknown(transferred = false)
        }
        return deliverFatal
    }

    override fun retire() {
        when (val result = retireWithResult()) {
            is Retirement.Complete -> Unit
            is Retirement.Pending -> throw DirectPendingException()
            is Retirement.Unknown -> throw DirectUnknownException(result.history)
            Retirement.Transferred -> Unit
        }
    }

    companion object {
        fun create() = DirectResolutionCapture()

        internal fun resourceGeneration(
            resources: String,
            artifact: String,
            implementation: Class<*>,
            sha256: String,
        ): String =
            HexFormat.of().formatHex(
                MessageDigest
                    .getInstance("SHA-256")
                    .digest((resources + "\u0000" + artifact + "\u0000" + implementation.name + "\u0000" + sha256).toByteArray()),
            )

        internal fun resolveBoundMethodDeclaringClass(
            binding: OperationBinding,
            implementation: Class<*>,
            classMismatchMessage: String? = null,
            missingMethodMessage: String? = null,
        ): Class<*> {
            val descriptor = when (binding.adapter) {
                OperationAdapter.CALLABLE -> checkNotNull(binding.adapterIdentity["entryPoint"])
                OperationAdapter.SPRING_METHOD -> {
                    val matches = binding.adapterIdentity["className"] == implementation.name
                    if (classMismatchMessage != null) require(matches) { classMismatchMessage } else require(matches)
                    checkNotNull(binding.adapterIdentity["methodDescriptor"])
                }
                OperationAdapter.KOOG_TOOL -> throw IllegalArgumentException("Koog actual tool binding belongs to the process adapter")
            }
            val matched = implementation.methods.singleOrNull { method ->
                method.name + MethodType.methodType(method.returnType, method.parameterTypes.toList()).toMethodDescriptorString() == descriptor
            }
            val resolved = if (missingMethodMessage != null) requireNotNull(matched) { missingMethodMessage } else requireNotNull(matched)
            return resolved.declaringClass
        }
    }
}

internal class ClaimActor(
    val thread: Thread,
    val permit: DirectClaimPermit,
)

private fun matchesValidatedClaim(
    validated: ClaimActor,
    permit: DirectClaimPermit,
): Boolean = validated.thread === Thread.currentThread() && validated.permit === permit

private fun retirementSnapshotFrom(
    observedPhase: DirectResolutionCapture.Phase,
    saved: Throwable?,
): PreparedResolutionRetirement =
    when (observedPhase) {
        is DirectResolutionCapture.Phase.Claimed -> PreparedResolutionRetirement.Transferred(saved)
        is DirectResolutionCapture.Phase.Retiring -> if (observedPhase.claim != null) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Pending(saved)
        is DirectResolutionCapture.Phase.Complete -> if (observedPhase.transferred) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Complete(saved)
        is DirectResolutionCapture.Phase.Unknown -> if (observedPhase.transferred) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Unknown(checkNotNull(saved))
        DirectResolutionCapture.Phase.New,
        is DirectResolutionCapture.Phase.Resolving,
        DirectResolutionCapture.Phase.RetainedSlots,
        is DirectResolutionCapture.Phase.Retained,
        -> PreparedResolutionRetirement.Pending(saved)
    }

private fun validationCaptureFor(
    current: DirectResolutionCapture.Phase,
    result: PreparedOperationResources,
): DirectResolutionCapture.Captured? =
    when (current) {
        is DirectResolutionCapture.Phase.Retained -> if (!current.retirementRequested && current.associated === result) current.captured else null
        is DirectResolutionCapture.Phase.Claimed -> if (!current.retirementReserved && current.associated === result) current.captured else null
        DirectResolutionCapture.Phase.New,
        is DirectResolutionCapture.Phase.Resolving,
        DirectResolutionCapture.Phase.RetainedSlots,
        is DirectResolutionCapture.Phase.Retiring,
        is DirectResolutionCapture.Phase.Complete,
        is DirectResolutionCapture.Phase.Unknown,
        -> null
    }

private fun reserveRetainedRetirement(
    current: DirectResolutionCapture.Phase.Retained,
    validators: Int,
    history: Throwable?,
    enterRetiring: () -> Unit,
): DirectResolutionCapture.Retirement.Pending? =
    if (validators != 0) {
        current.retirementRequested = true
        DirectResolutionCapture.Retirement.Pending(history)
    } else {
        enterRetiring()
        null
    }
