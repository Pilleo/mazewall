package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.enforcer.api.execution.PreparedStackScoping
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.engine.LiveSetup

internal class ScopingPreparation(
    val environment: InstallationEnvironment,
) {
    internal enum class ReleaseStage { INVALIDATE, RETIRE, NATIVE_REFUSED, NATIVE_UNKNOWN, RESOURCES, RESOURCES_UNKNOWN, SETTLED }

    internal enum class ReleasePass { Retained, Releasing }

    internal enum class ReleaseStep { NotAttempted, Complete, Unknown }

    internal enum class ResourceDisposition { Borrowed, AvailableOwned, ClaimedOwned }

    internal sealed interface PrepareRequest {
        data object Awaiting : PrepareRequest

        data class Failed(
            val cause: Throwable,
        ) : PrepareRequest
    }

    internal class ClaimProgress(
        val ready: State.Ready,
        val landlock: dev.mazewall.landlock.PreparedLandlock,
        val scoping: FrozenStackScoping.Live,
    ) {
        var helperCapture: HelperSupportCapture? = null
        var helperPlan: PreparedHelperReadPlan? = null
        val observationIdentity = ScopingObservationToken()
        private var boundGeneration: Long = 0
        val generation: Long get() = boundGeneration
        val initialState = State.Claiming(this)
        val initialDecision = Decision(initialState, listOf(Effect.SubmitClaim))

        fun bindGeneration(generation: Long) {
            check(boundGeneration == 0L && generation > 0L) { "Claim generation already bound or invalid" }
            boundGeneration = generation
        }
    }

    internal sealed interface ConstructionProgress {
        object Empty : ConstructionProgress

        class Reserved(
            val owner: InstallationOwner,
        ) : ConstructionProgress

        class Enrolled(
            val owner: InstallationOwner,
            val enrollment: Enrollment,
        ) : ConstructionProgress

        class Sealed(
            val owner: InstallationOwner,
            val enrollment: Enrollment,
            val sealed: InstallationOwner,
        ) : ConstructionProgress

        class Captured(
            val owner: InstallationOwner,
            val enrollment: Enrollment,
            val sealed: InstallationOwner,
            val frozen: FrozenStackScoping.Live,
            val result: LiveSetup.Ready<PreparedStackScoping>,
        ) : ConstructionProgress
    }

    internal sealed interface RetirementTarget {
        class ConstructionOnly(
            val frozen: FrozenStackScoping.Live? = null,
            val result: LiveSetup.Ready<PreparedStackScoping>? = null,
        ) : RetirementTarget

        class ReadyOwned(
            val resources: PreparedOperationResources,
        ) : RetirementTarget

        class ClaimOwned(
            val resources: PreparedOperationResources,
            val landlock: dev.mazewall.landlock.PreparedLandlock,
            val observationIdentity: ScopingObservationToken,
            val disposition: ResourceDisposition,
            val helperCapture: HelperSupportCapture? = null,
        ) : RetirementTarget
    }

    internal class RetirementProgress(
        val step: ReleaseStage = ReleaseStage.INVALIDATE,
        val inFlight: Boolean = false,
        val nativeOutcome: LiveCompletion? = null,
        val helperStep: ReleaseStep = ReleaseStep.NotAttempted,
        val landlockStep: ReleaseStep = ReleaseStep.NotAttempted,
        val resourceStep: ReleaseStep = ReleaseStep.NotAttempted,
        val failure: Throwable? = null,
    ) {
        fun copy(
            step: ReleaseStage = this.step,
            inFlight: Boolean = this.inFlight,
            nativeOutcome: LiveCompletion? = this.nativeOutcome,
            helperStep: ReleaseStep = this.helperStep,
            landlockStep: ReleaseStep = this.landlockStep,
            resourceStep: ReleaseStep = this.resourceStep,
            failure: Throwable? = this.failure,
        ): RetirementProgress = RetirementProgress(step, inFlight, nativeOutcome, helperStep, landlockStep, resourceStep, failure)
    }

    internal sealed interface State {
        class Constructing(
            val progress: ConstructionProgress = ConstructionProgress.Empty,
        ) : State

        class Ready(
            val owner: InstallationOwner,
            val enrollment: Enrollment,
            val sealed: InstallationOwner,
            val resources: PreparedOperationResources,
            val frozen: FrozenStackScoping.Live,
            val result: LiveSetup.Ready<PreparedStackScoping>,
        ) : State

        data class Claiming(
            val acquisition: ClaimProgress,
            val request: PrepareRequest = PrepareRequest.Awaiting,
            val disposition: ResourceDisposition = ResourceDisposition.AvailableOwned,
            val history: Throwable? = null,
        ) : State

        data class DomainOwned(
            val domain: OwnedDomain,
            val history: Throwable? = null,
        ) : State

        data class TransferredSettled(
            val domain: OwnedDomain,
            val history: Throwable? = null,
        ) : State

        class Retiring(
            val owner: InstallationOwner,
            val target: RetirementTarget,
            val progress: RetirementProgress = RetirementProgress(),
        ) : State {
            val observationIdentity: ScopingObservationToken?
                get() = (target as? RetirementTarget.ClaimOwned)?.observationIdentity

            val helperCapture: HelperSupportCapture?
                get() = (target as? RetirementTarget.ClaimOwned)?.helperCapture

            val landlock: dev.mazewall.landlock.PreparedLandlock?
                get() = (target as? RetirementTarget.ClaimOwned)?.landlock

            val resources: PreparedOperationResources?
                get() = when (target) {
                    is RetirementTarget.ConstructionOnly -> null
                    is RetirementTarget.ReadyOwned -> target.resources
                    is RetirementTarget.ClaimOwned -> target.resources
                }

            val disposition: ResourceDisposition
                get() = when (target) {
                    is RetirementTarget.ConstructionOnly -> ResourceDisposition.Borrowed
                    is RetirementTarget.ReadyOwned -> ResourceDisposition.AvailableOwned
                    is RetirementTarget.ClaimOwned -> target.disposition
                }

            fun copy(progress: RetirementProgress = this.progress): Retiring = Retiring(owner, target, progress)
        }

        data class PreparedSettled(
            val failure: Throwable?,
            val observationIdentity: ScopingObservationToken? = null,
        ) : State
    }

    internal sealed interface ObservationOrigin {
        data class Claim(
            val identity: ScopingObservationToken,
        ) : ObservationOrigin

        data class Domain(
            val domain: OwnedDomain,
        ) : ObservationOrigin
    }

    internal sealed interface WaitObservation {
        data class Initial(
            val cause: Throwable,
        ) : WaitObservation

        data class HistoryObservation(
            val original: Throwable,
            val merged: Throwable,
            val origin: ObservationOrigin,
        ) : WaitObservation
    }

    internal sealed interface Event {
        data class Reserved(
            val owner: InstallationOwner,
        ) : Event

        data class Enrolled(
            val enrollment: Enrollment,
        ) : Event

        data class Sealed(
            val owner: InstallationOwner,
            val frozen: FrozenStackScoping.Live? = null,
            val result: LiveSetup.Ready<PreparedStackScoping>? = null,
        ) : Event

        data class Publish(
            val next: State.Ready,
        ) : Event

        data class ConstructionFailed(
            val cause: Throwable?,
        ) : Event

        data class ClaimRequested(
            val runtime: dev.mazewall.enforcer.api.execution.ManagedRuntime,
            val policy: dev.mazewall.enforcer.api.PolicyDefinition<*>,
            val limits: dev.mazewall.enforcer.api.execution.DomainLimits,
            val native: dev.mazewall.platform.engine.RuntimeSnapshot,
            val runtimeOpen: Boolean,
            val generation: Long,
            val landlock: dev.mazewall.landlock.PreparedLandlock,
            val scoping: FrozenStackScoping.Live,
            val carrier: ClaimProgress,
        ) : Event

        data object ResourcesClaimed : Event

        data class LandlockPrepared(
            val owner: dev.mazewall.landlock.PreparedLandlock,
        ) : Event

        data class PrepareWaitFailed(
            val observation: WaitObservation,
        ) : Event

        data class DomainCommit(
            val domain: OwnedDomain,
            val runtimeOpen: Boolean,
        ) : Event {
            val decision = Decision(State.DomainOwned(domain), listOf(Effect.Notify))
        }

        data class ClaimFailed(
            val cause: Throwable,
        ) : Event

        data class DomainSettled(
            val domain: OwnedDomain,
            val history: Throwable?,
        ) : Event

        data object CloseRequested : Event

        data object DrainRequested : Event

        data object ReleaseRequested : Event

        data class ReleaseCompleted(
            val retiring: State.Retiring,
        ) : Event
    }

    internal sealed interface Effect {
        data object Notify : Effect

        data object SubmitClaim : Effect

        data object ObserveClaim : Effect

        data object ObserveDomain : Effect

        data class FailDomain(
            val domain: OwnedDomain,
            val cause: Throwable,
        ) : Effect

        data object SubmitRelease : Effect

        data class Reject(
            val cause: Throwable,
        ) : Effect
    }

    internal data class Decision(
        val state: State,
        val effects: List<Effect> = emptyList(),
    )

    internal val constructionFinished = java.util.concurrent.CompletableFuture<Unit>()
    internal val claimFinished = java.util.concurrent.CompletableFuture<Unit>()
    internal var state: State = State.Constructing()

    internal companion object {
        fun evaluate(
            state: State,
            event: Event,
        ): Decision =
            when (event) {
                is Event.Reserved -> reserved(state, event)
                is Event.Enrolled -> enrolled(state, event)
                is Event.Sealed -> sealed(state, event)
                is Event.Publish -> publish(state, event)
                is Event.ConstructionFailed -> constructionFailed(state, event)
                Event.CloseRequested, Event.DrainRequested -> closeOrDrain(state)
                Event.ReleaseRequested -> releaseRequested(state)
                is Event.ReleaseCompleted -> releaseCompleted(state, event)
                is Event.ClaimRequested, Event.ResourcesClaimed, is Event.LandlockPrepared,
                is Event.PrepareWaitFailed, is Event.DomainCommit, is Event.ClaimFailed,
                is Event.DomainSettled,
                -> evaluateClaim(state, event)
            }

        private fun evaluateClaim(
            state: State,
            event: Event,
        ): Decision =
            when (event) {
                is Event.ClaimRequested -> claimRequested(state, event)
                Event.ResourcesClaimed -> resourcesClaimed(state)
                is Event.LandlockPrepared -> landlockPrepared(state, event)
                is Event.PrepareWaitFailed -> prepareWaitFailed(state, event)
                is Event.DomainCommit -> domainCommit(state, event)
                is Event.ClaimFailed -> claimFailed(state, event)
                is Event.DomainSettled -> domainSettled(state, event)
                is Event.Reserved, is Event.Enrolled, is Event.Sealed, is Event.Publish,
                is Event.ConstructionFailed, Event.CloseRequested, Event.DrainRequested,
                Event.ReleaseRequested, is Event.ReleaseCompleted,
                -> reject(state)
            }

        private fun reserved(
            state: State,
            event: Event.Reserved,
        ): Decision {
            if (state !is State.Constructing) return reject(state)
            val progress = state.progress
            if (progress is ConstructionProgress.Empty) {
                return Decision(State.Constructing(ConstructionProgress.Reserved(event.owner)))
            }
            val currentOwner = progressOwner(progress)
            return if (currentOwner === event.owner) Decision(state) else reject(state)
        }

        private fun progressOwner(progress: ConstructionProgress): InstallationOwner? =
            when (progress) {
                ConstructionProgress.Empty -> null
                is ConstructionProgress.Reserved -> progress.owner
                is ConstructionProgress.Enrolled -> progress.owner
                is ConstructionProgress.Sealed -> progress.owner
                is ConstructionProgress.Captured -> progress.owner
            }

        private fun enrolled(
            state: State,
            event: Event.Enrolled,
        ): Decision =
            when (state) {
                is State.Constructing -> when (val progress = state.progress) {
                    is ConstructionProgress.Reserved -> if (progress.owner === event.enrollment.owner) {
                        Decision(State.Constructing(ConstructionProgress.Enrolled(progress.owner, event.enrollment)))
                    } else {
                        reject(state)
                    }
                    is ConstructionProgress.Enrolled -> if (progress.owner === event.enrollment.owner) {
                        Decision(State.Constructing(ConstructionProgress.Enrolled(progress.owner, event.enrollment)))
                    } else {
                        reject(state)
                    }
                    ConstructionProgress.Empty, is ConstructionProgress.Sealed, is ConstructionProgress.Captured -> reject(state)
                }
                is State.Ready, is State.Retiring, is State.PreparedSettled, is State.Claiming, is State.DomainOwned, is State.TransferredSettled -> reject(state)
            }

        private fun sealed(
            state: State,
            event: Event.Sealed,
        ): Decision {
            if (state !is State.Constructing) return reject(state)
            return when (val progress = state.progress) {
                is ConstructionProgress.Enrolled -> sealEnrolled(state, progress, event)
                is ConstructionProgress.Sealed -> sealCapturedOrRepeat(state, progress, event)
                ConstructionProgress.Empty, is ConstructionProgress.Reserved, is ConstructionProgress.Captured -> reject(state)
            }
        }

        private fun sealEnrolled(
            state: State,
            progress: ConstructionProgress.Enrolled,
            event: Event.Sealed,
        ): Decision =
            if (event.frozen == null && event.result == null && sealedMatches(progress.owner, progress.enrollment, event.owner)) {
                Decision(State.Constructing(ConstructionProgress.Sealed(progress.owner, progress.enrollment, event.owner)))
            } else {
                reject(state)
            }

        private fun sealCapturedOrRepeat(
            state: State,
            progress: ConstructionProgress.Sealed,
            event: Event.Sealed,
        ): Decision {
            if (!sealedMatches(progress.owner, progress.enrollment, event.owner) || (event.frozen == null) != (event.result == null)) {
                return reject(state)
            }
            val frozen = event.frozen
            val result = event.result
            return when {
                frozen == null || result == null -> Decision(state)
                progress.sealed === event.owner ->
                    Decision(
                        State.Constructing(
                            ConstructionProgress.Captured(progress.owner, progress.enrollment, progress.sealed, frozen, result),
                        ),
                    )
                else -> reject(state)
            }
        }

        private fun publish(
            state: State,
            event: Event.Publish,
        ): Decision =
            when (state) {
                is State.Constructing -> {
                    val progress = state.progress
                    if (progress is ConstructionProgress.Captured &&
                        event.next.owner === progress.owner &&
                        event.next.enrollment === progress.enrollment &&
                        event.next.sealed === progress.sealed &&
                        event.next.frozen === progress.frozen &&
                        event.next.result === progress.result
                    ) {
                        Decision(event.next)
                    } else {
                        reject(state)
                    }
                }
                is State.Ready, is State.Retiring, is State.PreparedSettled, is State.Claiming, is State.DomainOwned, is State.TransferredSettled -> reject(state)
            }

        private fun constructionFailed(
            state: State,
            event: Event.ConstructionFailed,
        ): Decision =
            when (state) {
                is State.Constructing -> when (val progress = state.progress) {
                    ConstructionProgress.Empty -> Decision(State.PreparedSettled(event.cause), listOf(Effect.Notify))
                    is ConstructionProgress.Reserved ->
                        Decision(State.Retiring(progress.owner, RetirementTarget.ConstructionOnly(), RetirementProgress(failure = event.cause)), listOf(Effect.Notify))
                    is ConstructionProgress.Enrolled ->
                        Decision(State.Retiring(progress.owner, RetirementTarget.ConstructionOnly(), RetirementProgress(failure = event.cause)), listOf(Effect.Notify))
                    is ConstructionProgress.Sealed ->
                        Decision(State.Retiring(progress.owner, RetirementTarget.ConstructionOnly(), RetirementProgress(failure = event.cause)), listOf(Effect.Notify))
                    is ConstructionProgress.Captured ->
                        Decision(
                            State.Retiring(
                                progress.owner,
                                RetirementTarget.ConstructionOnly(progress.frozen, progress.result),
                                RetirementProgress(failure = event.cause),
                            ),
                            listOf(Effect.Notify),
                        )
                }
                is State.Ready, is State.Retiring, is State.PreparedSettled, is State.Claiming, is State.DomainOwned, is State.TransferredSettled -> reject(state)
            }

        private fun closeOrDrain(state: State): Decision =
            when (state) {
                is State.Constructing -> Decision(state)
                is State.Ready -> Decision(State.Retiring(state.owner, RetirementTarget.ReadyOwned(state.resources)))
                is State.Claiming -> Decision(state, listOf(Effect.ObserveClaim))
                is State.DomainOwned -> Decision(state, listOf(Effect.ObserveDomain))
                is State.Retiring, is State.PreparedSettled, is State.TransferredSettled -> Decision(state)
            }

        private fun releaseRequested(state: State): Decision =
            when (state) {
                is State.Retiring -> if (!state.progress.inFlight) {
                    Decision(state.copy(progress = state.progress.copy(inFlight = true)), listOf(Effect.SubmitRelease))
                } else {
                    Decision(state)
                }
                is State.Constructing, is State.Ready, is State.PreparedSettled, is State.Claiming, is State.DomainOwned, is State.TransferredSettled -> reject(state)
            }

        private fun sameReleaseOwner(
            original: State.Retiring,
            next: State.Retiring,
        ): Boolean =
            next.owner === original.owner &&
                next.target === original.target &&
                next.landlock === original.landlock &&
                next.helperCapture === original.helperCapture &&
                next.observationIdentity === original.observationIdentity &&
                (next.progress.step != ReleaseStage.SETTLED || next.helperCapture == null || next.progress.helperStep == ReleaseStep.Complete)

        private fun releaseCompleted(
            state: State,
            event: Event.ReleaseCompleted,
        ): Decision =
            when (state) {
                is State.Retiring -> if (state.progress.inFlight &&
                    sameReleaseOwner(state, event.retiring)
                ) {
                    val history = event.retiring.progress.failure?.let {
                        dev.mazewall.platform.fd.CleanupFailures
                            .merge(state.progress.failure, it)
                    } ?: state.progress.failure
                    if (event.retiring.progress.step == ReleaseStage.SETTLED) {
                        Decision(State.PreparedSettled(history, event.retiring.observationIdentity), listOf(Effect.Notify))
                    } else {
                        Decision(event.retiring.copy(progress = event.retiring.progress.copy(inFlight = false, failure = history)), listOf(Effect.Notify))
                    }
                } else {
                    reject(state)
                }
                is State.Constructing, is State.Ready, is State.PreparedSettled, is State.Claiming, is State.DomainOwned, is State.TransferredSettled -> reject(state)
            }

        private fun claimRequested(
            state: State,
            event: Event.ClaimRequested,
        ): Decision {
            val carrier = event.carrier
            if (state !is State.Ready ||
                !event.runtimeOpen ||
                event.generation <= 0 ||
                !matchesCarrier(state, event) ||
                !matchesClaimInputs(state, event)
            ) {
                return reject(state)
            }
            return carrier.initialDecision
        }

        private fun matchesClaimInputs(
            state: State.Ready,
            event: Event.ClaimRequested,
        ): Boolean =
            state.frozen.bootstrap.matchesClaim(event.runtime, event.policy, event.limits, event.native) &&
                state.frozen.bootstrap.ownsRetainedShell(event.landlock)

        private fun matchesCarrier(
            state: State.Ready,
            event: Event.ClaimRequested,
        ): Boolean =
            event.carrier.ready === state &&
                event.carrier.generation == event.generation &&
                event.carrier.scoping === event.scoping &&
                event.carrier.landlock === event.landlock &&
                event.scoping === state.frozen

        private fun resourcesClaimed(state: State): Decision =
            if (state is State.Claiming && state.disposition == ResourceDisposition.AvailableOwned) {
                Decision(state.copy(disposition = ResourceDisposition.ClaimedOwned))
            } else {
                reject(state)
            }

        private fun landlockPrepared(
            state: State,
            event: Event.LandlockPrepared,
        ): Decision = if (state is State.Claiming && state.acquisition.landlock === event.owner) Decision(state) else reject(state)

        fun observationOrigin(state: State): ObservationOrigin =
            when (state) {
                is State.Claiming -> ObservationOrigin.Claim(state.acquisition.observationIdentity)
                is State.Retiring -> ObservationOrigin.Claim(checkNotNull(state.observationIdentity))
                is State.PreparedSettled -> ObservationOrigin.Claim(checkNotNull(state.observationIdentity))
                is State.DomainOwned -> ObservationOrigin.Domain(state.domain)
                is State.TransferredSettled -> ObservationOrigin.Domain(state.domain)
                is State.Constructing, is State.Ready -> error("No admitted claim for wait observation")
            }

        private fun prepareWaitFailed(
            state: State,
            event: Event.PrepareWaitFailed,
        ): Decision =
            when (val observation = event.observation) {
                is WaitObservation.Initial -> initialWaitFailure(state, observation.cause)
                is WaitObservation.HistoryObservation -> observeWaitHistory(state, observation)
            }

        private fun initialWaitFailure(
            state: State,
            cause: Throwable,
        ): Decision =
            when (state) {
                is State.Claiming -> if (state.request is PrepareRequest.Awaiting) {
                    Decision(state.copy(request = PrepareRequest.Failed(cause), history = cause))
                } else {
                    Decision(state)
                }
                is State.DomainOwned -> if (containsScopingFailure(state.history, cause)) {
                    Decision(state)
                } else {
                    Decision(
                        state.copy(
                            history = dev.mazewall.platform.fd.CleanupFailures
                        .merge(state.history, cause),
                        ),
                            listOf(Effect.FailDomain(state.domain, cause)),
                    )
                }
                is State.TransferredSettled -> if (containsScopingFailure(state.history, cause)) {
                    Decision(state)
                } else {
                    Decision(
                        state.copy(
                            history = dev.mazewall.platform.fd.CleanupFailures
                        .merge(state.history, cause),
                        ),
                            listOf(Effect.FailDomain(state.domain, cause)),
                    )
                }
                is State.Retiring -> Decision(
                    state.copy(
                        progress = state.progress.copy(
                            failure = dev.mazewall.platform.fd.CleanupFailures
                                .merge(state.progress.failure, cause),
                        ),
                    ),
                )
                is State.PreparedSettled -> Decision(
                    state.copy(
                        failure = dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.failure, cause),
                    ),
                )
                is State.Constructing, is State.Ready -> reject(state)
            }

        private fun observeWaitHistory(
            state: State,
            observation: WaitObservation.HistoryObservation,
        ): Decision {
            if (!matchesObservation(state, observation)) return reject(state)
            val merged = observation.merged
            return when (state) {
                is State.Claiming -> Decision(
                    state.copy(
                        history = dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.history, merged),
                    ),
                )
                is State.Retiring -> Decision(
                    state.copy(
                        progress = state.progress.copy(
                            failure = dev.mazewall.platform.fd.CleanupFailures
                                .merge(state.progress.failure, merged),
                        ),
                    ),
                )
                is State.PreparedSettled -> Decision(
                    state.copy(
                        failure = dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.failure, merged),
                    ),
                )
                is State.DomainOwned -> Decision(
                    state.copy(
                        history = dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.history, merged),
                    ),
                )
                is State.TransferredSettled -> Decision(
                    state.copy(
                        history = dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.history, merged),
                    ),
                )
                is State.Constructing, is State.Ready -> reject(state)
            }
        }

        private fun matchesObservation(
            state: State,
            observation: WaitObservation.HistoryObservation,
        ): Boolean {
            val history = observationHistory(state)
            val exact = when (val origin = observation.origin) {
                is ObservationOrigin.Claim -> when (state) {
                    is State.Claiming -> state.acquisition.observationIdentity === origin.identity
                    is State.Retiring -> state.observationIdentity === origin.identity
                    is State.PreparedSettled -> state.observationIdentity === origin.identity
                    is State.Constructing, is State.Ready, is State.DomainOwned, is State.TransferredSettled -> false
                }
                is ObservationOrigin.Domain -> when (state) {
                    is State.DomainOwned -> state.domain === origin.domain
                    is State.TransferredSettled -> state.domain === origin.domain
                    is State.Constructing, is State.Ready, is State.Claiming, is State.Retiring, is State.PreparedSettled -> false
                }
            }
            return exact && containsScopingFailure(history, observation.original)
        }

        private fun observationHistory(state: State): Throwable? =
            when (state) {
                is State.Claiming -> state.history
                is State.Retiring -> state.progress.failure
                is State.PreparedSettled -> state.failure
                is State.DomainOwned -> state.history
                is State.TransferredSettled -> state.history
                is State.Constructing, is State.Ready -> null
            }

        private fun domainCommit(
            state: State,
            event: Event.DomainCommit,
        ): Decision =
            if (state is State.Claiming &&
                event.runtimeOpen &&
                state.request is PrepareRequest.Awaiting &&
                state.disposition == ResourceDisposition.ClaimedOwned &&
                event.domain.generation == state.acquisition.generation &&
                event.domain.scoping === state.acquisition.scoping
            ) {
                event.decision
            } else {
                reject(state)
            }

        private fun claimFailed(
            state: State,
            event: Event.ClaimFailed,
        ): Decision {
            if (state !is State.Claiming) return reject(state)
            val claim = state.acquisition
            val waitFailure = state.history ?: (state.request as? PrepareRequest.Failed)?.cause
            val cause = dev.mazewall.platform.fd.CleanupFailures
                .merge(waitFailure, event.cause)
            return Decision(
                State.Retiring(
                    claim.ready.owner,
                    RetirementTarget.ClaimOwned(
                        resources = claim.ready.resources,
                        landlock = claim.landlock,
                        observationIdentity = claim.observationIdentity,
                        disposition = state.disposition,
                        helperCapture = claim.helperCapture,
                    ),
                    RetirementProgress(failure = cause),
                ),
                listOf(Effect.Notify),
            )
        }

        private fun domainSettled(
            state: State,
            event: Event.DomainSettled,
        ): Decision =
            when (state) {
            is State.DomainOwned -> if (state.domain === event.domain) {
                Decision(
                State.TransferredSettled(
                    state.domain,
                    event.history?.let {
                    dev.mazewall.platform.fd.CleanupFailures
                    .merge(state.history, it)
                } ?: state.history,
                ),
            )
            } else {
                reject(state)
            }
            is State.TransferredSettled -> if (state.domain === event.domain) Decision(state) else reject(state)
            is State.Constructing, is State.Ready, is State.Claiming,
            is State.Retiring, is State.PreparedSettled,
            -> reject(state)
        }

        private fun sealedMatches(
            owner: InstallationOwner,
            enrollment: Enrollment,
            sealed: InstallationOwner,
        ): Boolean = sealedMatchesOwner(owner, enrollment, sealed)

        private fun reject(state: State) = Decision(state, listOf(Effect.Reject(IllegalStateException("Invalid scoping transition"))))
    }
}
