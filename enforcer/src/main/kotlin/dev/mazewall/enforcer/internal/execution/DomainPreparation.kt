package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

internal class DomainPreparationContext(
    val runtime: ManagedRuntime,
    val shared: ManagedRuntime.RuntimeState,
    val id: Long,
    val environment: InstallationEnvironment,
    val preparationTimeout: Duration,
)

internal class DomainPreparationRequest(
    val context: DomainPreparationContext,
    val definition: PolicyDefinition<*>,
    val limits: DomainLimits,
    val artifact: ReviewedOperationArtifact?,
    val resources: PreparedOperationResources?,
    val frozenScoping: FrozenStackScoping.Legacy,
    val confined: ConfinedHelperConfiguration?,
    val resourceRef: AtomicReference<OwnedDomain?>,
)

internal fun prepareDomainOnManager(request: DomainPreparationRequest): InProcessDomain {
    val ctx = request.context
    synchronized(ctx.shared.lock) { requireRuntimeOpen(ctx.shared.phase == ManagedRuntimePhase.Open) }
    claimOperationForDomain(request)
    val capturedResources = request.resources?.resources ?: captureDomainResources(request)
    return ResourceRetirement.runWithRollback(
        action = {
            val landlock = allocateDomainLandlock(capturedResources, request)
            ResourceRetirement.runWithRollback(
                action = { commitAndPrepareDomain(request, landlock) },
                rollback = { if (request.resourceRef.get() == null) landlock?.retire() },
            )
        },
        rollback = {
            if (request.resourceRef.get() == null) {
                if (request.resources != null) request.resources.retire() else capturedResources?.retire()
            }
        },
    )
}

private fun claimOperationForDomain(request: DomainPreparationRequest) {
    val resources = request.resources ?: return
    val reviewed = checkNotNull(request.artifact)
    val env = request.context.environment
    resources.claim(
        reviewed.binding,
        reviewed.document.policy as CanonicalPolicyArtifact.Worker,
        env.native,
        env.platform.capabilities.matrix.landlockAbiVersion,
    )
}

private fun captureDomainResources(request: DomainPreparationRequest): PreparedResourceSet? =
    if (request.definition.enforceLandlock) PreparedResourceSet.capture(request.definition, request.context.environment.native) else null

private fun allocateDomainLandlock(
    capturedResources: PreparedResourceSet?,
    request: DomainPreparationRequest,
): PreparedLandlock? =
    if (capturedResources != null && request.definition.enforceLandlock) {
        PreparedLandlock.allocate(capturedResources, request.context.environment, ownsResources = false)
    } else {
        null
    }

private fun commitAndPrepareDomain(
    request: DomainPreparationRequest,
    landlock: PreparedLandlock?,
): InProcessDomain {
    val ctx = request.context
    val lock = ctx.shared.lock
    if (landlock != null) {
        val _ = PreparedLandlock.prepare(request.definition, ctx.environment, landlock)
    }
    val generation = synchronized(lock) {
        requireRuntimeOpen(ctx.shared.phase == ManagedRuntimePhase.Open)
        Math.addExact(ctx.shared.nextGeneration, 1L).also { ctx.shared.nextGeneration = it }
    }
    val domain = OwnedDomain(
        generation,
        request.limits,
        request.definition,
        ctx.environment,
        landlock,
        request.resources,
        "mazewall-domain-${ctx.id}-$generation-",
        request.frozenScoping,
        request.confined,
    )
    synchronized(lock) {
        requireRuntimeOpen(ctx.shared.phase == ManagedRuntimePhase.Open)
        check(
            ctx.shared.domains.values
                .all { !it.failedRetirementPending() && it.cleanupFailure.get() == null },
        ) {
            "Prior failed generation still has live execution or cleanup"
        }
        releaseCleanupSuccessful(ctx.shared.domains)
        ctx.shared.domains[domain.generation] = domain
        request.resourceRef.set(domain)
    }
    return FailureBoundary.runCatchingAll(
        action = {
            domain.prepare(Deadline.afterDuration(ctx.preparationTimeout))
            synchronized(lock) { requireRuntimeOpen(ctx.shared.phase == ManagedRuntimePhase.Open) }
            InProcessDomain(ctx.runtime, domain)
        },
        onFailure = { failure ->
            domain.fail(failure)
            throw failure
        },
    )
}
