@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.profiler.api.TraceEvent
import org.jetbrains.annotations.ApiStatus

/**
 * The result of a [Profiler.profile] invocation.
 *
 * @param T The type of value returned by the profiled lambda.
 * @property value    The value returned by the profiled lambda.
 * @property behavior Everything the profiler observed during the run.
 * @param stackProfile Map of events to their captured stack traces.
 * @param coverage Measured coverage metadata for the profiled run.
 * @param observations Recorded observation events associated with the result.
 * @param structuredOwner Optional owner retaining structured profiling evidence.
 *
 * To compile a policy: result.toPolicy() (refuses incomplete coverage)
 * To get DSL:          result.toDsl() (same coverage gate as toPolicy)
 * Raw behavior merging does not merge measured coverage or certify a complete result.
 * Retain each result's [toProfileDocumentJson] diagnostics and review the observed scope.
 *
 * Do not call [BillOfBehavior.toDsl] without [ProfilingCoverage]; the default is [ProfilingCoverage.absent]
 * which is incomplete.
 */
public class ProfilingResult<T> private constructor(
    public val value: T,
    public val behavior: BillOfBehavior,
    stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>,
    coverage: ProfilingCoverage,
    observations: List<ProfileObservation>,
    private val structuredOwner: StructuredProfileEvidence?,
) {
    @JvmOverloads
    public constructor(
        value: T,
        behavior: BillOfBehavior,
        coverage: ProfilingCoverage = defaultLegacyCoverage(),
    ) : this(value, behavior, emptyMap(), coverage, emptyList(), null)

    internal constructor(
        value: T,
        behavior: BillOfBehavior,
        stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>,
        coverage: ProfilingCoverage = defaultLegacyCoverage(),
        observations: List<ProfileObservation> = emptyList(),
    ) : this(value, behavior, stackProfile, coverage, observations, null)

    public val coverage: ProfilingCoverage =
        when {
            structuredOwner != null ->
                coverage.copy(
                    strategy = ProfileStrategy.HOTSPOT_AGENTLESS,
                    integrity = coverage.integrity.copy(complete = false),
                )
            coverage.complete && !coverage.matchesBehavior(behavior) ->
                coverage.invalidateForBehaviorMismatch()
            else -> coverage
        }

    /** Ordered immutable provider evidence; absent for existing profiling mechanisms. */
    @MazewallExperimental
    @get:ApiStatus.Experimental
    public val structuredEvidence: StructuredProfileEvidence? get() = structuredOwner
    private val stackProfileStorage = ImmutableStackProfile.copyOf(stackProfile)
    internal val stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>
        get() = stackProfileStorage.snapshot()
    internal val observations: List<ProfileObservation> = java.util.List.copyOf(
        observations.map { observation ->
            when (observation) {
                is ProfileObservation.Syscall -> observation.withPathResolution(observation.pathResolution)
                is ProfileObservation.IoUring -> observation.withPathResolution(observation.pathResolution)
                is ProfileObservation.Connect -> observation.withPathResolution(observation.pathResolution)
            }
        },
    )

    public fun copy(
        value: T = this.value,
        behavior: BillOfBehavior = this.behavior,
        coverage: ProfilingCoverage = this.coverage,
    ): ProfilingResult<T> = copyWithEvidence(value, behavior, this.stackProfile, coverage, this.observations)

    internal fun copyWithEvidence(
        value: T = this.value,
        behavior: BillOfBehavior = this.behavior,
        stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = this.stackProfile,
        coverage: ProfilingCoverage = this.coverage,
        observations: List<ProfileObservation> = this.observations,
    ): ProfilingResult<T> {
        val effectiveCoverage =
            if (behavior.evidenceDigest() != this.behavior.evidenceDigest() && coverage === this.coverage && coverage.complete) {
                coverage.invalidateForBehaviorMismatch()
            } else {
                coverage
            }
        return ProfilingResult(value, behavior, stackProfile, effectiveCoverage, observations, structuredOwner)
    }

    internal fun withStructuredEvidence(evidence: StructuredProfileEvidence): ProfilingResult<T> = ProfilingResult(value, behavior, stackProfile, coverage, observations, evidence)

    internal fun <R> withValue(value: R): ProfilingResult<R> = ProfilingResult(value, behavior, stackProfile, coverage, observations, structuredOwner)

    /** Serializes behavior/coverage, never [value] or stacks. Save typed diagnostics via [StructuredProfileEvidence.toJson]. */
    public fun toProfileDocumentJson(): String = ProfileDocument.from(this).toJson()

    /** Exports the observed behavior and measured coverage as an SBOB v0.4.0 `RuntimeProfile`. */
    @JvmOverloads
    public fun toRuntimeProfile(
        name: String,
        subject: String = io.mazewall.profiler.compiler.RuntimeProfileExporter.DEFAULT_SUBJECT,
    ): io.mazewall.sbob.schema.RuntimeProfileDocument = behavior.toRuntimeProfile(name, subject, coverage)

    /** Serializes the observed behavior and measured coverage as deterministic SBOB v0.4.0 YAML. */
    @JvmOverloads
    public fun toRuntimeProfileYaml(
        name: String,
        subject: String = io.mazewall.profiler.compiler.RuntimeProfileExporter.DEFAULT_SUBJECT,
    ): String = behavior.toRuntimeProfileYaml(name, subject, coverage)

    @JvmOverloads
    public fun toPolicy(
        base: io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled> =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
        baseCwd: java.nio.file.Path? = null,
        denyExecutableMappings: Boolean = false,
    ): io.mazewall.enforcer.api.Policy<io.mazewall.enforcer.api.PolicyScope.ThreadLocalOnly, io.mazewall.enforcer.api.Uncompiled> = behavior.toPolicy(base, baseCwd, coverage, denyExecutableMappings)

    @JvmSynthetic
    @JvmName("toPolicyAllowingIncomplete")
    internal fun toPolicyAllowingIncomplete(
        base: io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled> =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
        baseCwd: java.nio.file.Path? = null,
        denyExecutableMappings: Boolean = false,
    ): io.mazewall.enforcer.api.Policy<io.mazewall.enforcer.api.PolicyScope.ThreadLocalOnly, io.mazewall.enforcer.api.Uncompiled> =
        behavior.toPolicyAllowingIncomplete(base, baseCwd, coverage, denyExecutableMappings)

    @io.mazewall.enforcer.api.MazewallExperimental
    @org.jetbrains.annotations.ApiStatus.Experimental
    @JvmOverloads
    public fun toProcessSandboxSpec(
        base: io.mazewall.enforcer.api.ProcessSandboxSpec,
        allowUnrestrictedNetworkFallback: Boolean = false,
    ): ProcessSandboxCompilation =
        io.mazewall.profiler.compiler.SubprocessSpecCompiler.compile(
            behavior = behavior,
            coverage = coverage,
            base = base,
            allowUnrestrictedNetworkFallback = allowUnrestrictedNetworkFallback,
        )

    @JvmOverloads
    public fun toDsl(
        basePolicyName: String = "ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()",
        base: io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled> =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
        baseCwd: java.nio.file.Path? = null,
        denyExecutableMappings: Boolean = false,
    ): String = behavior.toDsl(basePolicyName, base, baseCwd, coverage, denyExecutableMappings)

    @JvmSynthetic
    @JvmName("toDslAllowingIncomplete")
    internal fun toDslAllowingIncomplete(
        basePolicyName: String = "ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()",
        base: io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled> =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
        baseCwd: java.nio.file.Path? = null,
        denyExecutableMappings: Boolean = false,
    ): String = behavior.toDslAllowingIncomplete(basePolicyName, base, baseCwd, coverage, denyExecutableMappings)

    /**
     * Compiles this profile into policies for [io.mazewall.enforcer.api.ContainedExecutors.installOnDedicatedProcess].
     * Incomplete coverage fails closed; it never produces a worker allow-list.
     * Defaults HotSpot-safe (`allowMmapExec = true`); pass `denyExecutableMappings = true` for GraalVM Native Image.
     * Collection completeness applies only to the measured scope; it does not approve the generated policy or cover future workload paths.
     */
    @JvmOverloads
    public fun toDedicatedWorkerPolicies(denyExecutableMappings: Boolean = false): Array<io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled>> {
        val baseBuilder =
            io.mazewall.enforcer.api.WorkerPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
        if (denyExecutableMappings) baseBuilder.denyExecutableMappings()
        val base = baseBuilder.build()
        val bob = toPolicy(base = base, denyExecutableMappings = denyExecutableMappings)
        val workerFs =
            io.mazewall.enforcer.api.WorkerPolicyBuilder
                .denyList()
                .allowJvmClasspath()
                .apply { if (denyExecutableMappings) denyExecutableMappings() }
                .build()
        val noProc =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockProcessCreation()
                .apply { if (denyExecutableMappings) denyExecutableMappings() }
                .build()
        val noNet =
            io.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .allowNonThreadClone()
                .blockNetwork()
                .apply { if (denyExecutableMappings) denyExecutableMappings() }
                .build()
        return arrayOf(
            workerFs,
            noProc,
            noNet,
            bob,
        )
    }

    public companion object {
        /**
         * Portal worker opt-in: the document must preserve measured complete
         * coverage. Plain SBoB JSON and legacy attestations are rejected.
         */
        @JvmStatic
        public fun dedicatedWorkerPoliciesFromDocument(json: String): Array<io.mazewall.enforcer.api.Policy<*, io.mazewall.enforcer.api.Uncompiled>> {
            val document = try {
                ProfileDocument.fromJson(json)
            } catch (_: IllegalArgumentException) {
                // Also covers kotlinx.serialization.SerializationException (a subclass of IllegalArgumentException).
                throw IncompleteProfileException(ProfilingCoverage.absent())
            }
            return ProfilingResult(Unit, document.behavior, emptyMap(), document.coverage).toDedicatedWorkerPolicies()
        }
    }
}

private fun defaultLegacyCoverage(): ProfilingCoverage =
    ProfilingCoverage(
        strategy = ProfileStrategy.USER_NOTIF,
        strategyReason = "legacy result without coverage",
        processWide = false,
        ioUring = IoUringVisibility.UNSEEN,
        pathResolution = PathResolutionQuality.NONE,
        stacks = StackAttribution.SKIPPED,
        droppedEvents = 0,
        drainComplete = false,
        environment = ProfileEnvironment("unknown", EbpfLoad.Denied("unprobed")),
        integrity = ProfileIntegrity(false),
    )
