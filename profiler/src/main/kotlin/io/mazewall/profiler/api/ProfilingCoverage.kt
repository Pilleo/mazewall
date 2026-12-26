package io.mazewall.profiler.api

import io.mazewall.platform.MazewallException
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.internal.ProfilerSyscallCatalog

/**
 * Operator-selectable session strategy. [AUTO] records the concrete choice in [ProfilingCoverage.strategyReason].
 * Non-session collectors (`STRACE`, `SUBPROCESS_USER_NOTIF`) are represented by [ProfileCollectorKind].
 */
public enum class ProfileStrategy {
    USER_NOTIF,
    EBPF,
    HYBRID_NO_URING,
    AUTO,

    /** Explicit external collector; pinned interpreter/Serial runtime, process-wide selected openat entries only. */
    HOTSPOT_AGENTLESS,
}

/** Concrete collector mechanism recorded in [ProfilingCoverage] and serialized profile documents. */
public enum class ProfileCollectorKind {
    USER_NOTIF,
    STRACE,
    EBPF,
    HYBRID_NO_URING,
    HOTSPOT_AGENTLESS,
    SUBPROCESS_USER_NOTIF,
    ;

    internal fun toStrategyOrNull(): ProfileStrategy? =
        when (this) {
            USER_NOTIF -> ProfileStrategy.USER_NOTIF
            EBPF -> ProfileStrategy.EBPF
            HYBRID_NO_URING -> ProfileStrategy.HYBRID_NO_URING
            HOTSPOT_AGENTLESS -> ProfileStrategy.HOTSPOT_AGENTLESS
            STRACE, SUBPROCESS_USER_NOTIF -> null
        }
}

internal fun ProfileStrategy.toCollectorKind(): ProfileCollectorKind =
    when (this) {
        ProfileStrategy.USER_NOTIF, ProfileStrategy.AUTO -> ProfileCollectorKind.USER_NOTIF
        ProfileStrategy.EBPF -> ProfileCollectorKind.EBPF
        ProfileStrategy.HYBRID_NO_URING -> ProfileCollectorKind.HYBRID_NO_URING
        ProfileStrategy.HOTSPOT_AGENTLESS -> ProfileCollectorKind.HOTSPOT_AGENTLESS
    }

public enum class IoUringVisibility {
    /** eBPF (or equivalent) saw io_uring submission paths. */
    OBSERVED,

    /** Caller disabled io_uring so USER_NOTIF saw POSIX fallbacks. */
    DISABLED_FOR_HYBRID,

    /** io_uring syscalls were seen; destinations were not. */
    BLIND,

    /** Kernel or OCI profile rejects io_uring_setup. */
    BLOCKED,

    /** No io_uring syscalls in this run; destinations remain unobservable to this collector. */
    UNSEEN,
}

public enum class StackAttribution {
    CAPTURED,
    SKIPPED,
}

public enum class PathResolutionQuality {
    RESOLVED,
    TRUNCATED,
    FAILED,
    MIXED,
    NONE,
}

public data class ProfileEnvironment(
    val kernelRelease: String,
    val ebpfLoad: EbpfLoad,
    val landlockAbi: Int? = null,
    val ioUringDisabled: Boolean? = null,
)

/**
 * Completeness as a type, not a free Boolean. `toPolicy`/`BillOfBehavior.toDsl`
 * must switch on this; do not replace [ProfilingCoverage.integrity] with a fabricated complete value.
 */
public sealed interface ProfileEvidence {
    public data object Complete : ProfileEvidence

    public data class Incomplete(
        val reasons: List<String>,
    ) : ProfileEvidence
}

/** Immutable completeness decision and its operator-facing diagnostics. */
internal class ProfileIntegrity internal constructor(
    public val complete: Boolean,
    warnings: List<String> = emptyList(),
    internal val boundBehaviorDigest: String? = null,
    pathFailures: List<PathResolutionFailure> = emptyList(),
) {
    public val pathFailures: List<PathResolutionFailure> = java.util.List.copyOf(pathFailures)
    public val warnings: List<String> =
        java.util.List.copyOf(
            (warnings + this.pathFailures.map { "path operand ${it.operandIndex}: ${it.reason}; ${it.detail}" }).distinct(),
        )

    internal fun copy(
        complete: Boolean = this.complete,
        warnings: List<String> = this.warnings,
        boundBehaviorDigest: String? = this.boundBehaviorDigest,
        pathFailures: List<PathResolutionFailure> = this.pathFailures,
    ): ProfileIntegrity = ProfileIntegrity(complete, warnings, boundBehaviorDigest, pathFailures)

    override fun equals(other: Any?): Boolean =
        other is ProfileIntegrity &&
            complete == other.complete &&
            warnings == other.warnings &&
            boundBehaviorDigest == other.boundBehaviorDigest &&
            pathFailures == other.pathFailures

    override fun hashCode(): Int =
        ((31 * complete.hashCode() + warnings.hashCode()) * 31 + (boundBehaviorDigest?.hashCode() ?: 0)) * 31 +
            pathFailures.hashCode()
}

/**
 * Evidence about what a profile can honestly claim within its observed collector scope.
 * Public conversion refuses incomplete results; completeness is not future-path coverage or approval.
 *
 * This compatibility type is an intentionally flat public record. Grouping its fields would
 * make the immutable evidence less cohesive, so completeness and diagnostics are grouped in
 * [ProfileIntegrity] while the remaining observation dimensions stay directly addressable.
 */
internal data class CollectorSelection(
    val strategy: ProfileStrategy?,
    val collectorKind: ProfileCollectorKind,
)

public class ProfilingCoverage internal constructor(
    private val selection: CollectorSelection,
    public val strategyReason: String,
    public val processWide: Boolean,
    public val ioUring: IoUringVisibility,
    public val pathResolution: PathResolutionQuality,
    public val stacks: StackAttribution,
    public val droppedEvents: Int,
    public val drainComplete: Boolean,
    public val environment: ProfileEnvironment,
    internal val integrity: ProfileIntegrity,
) {
    public val strategy: ProfileStrategy? get() = selection.strategy
    public val collectorKind: ProfileCollectorKind get() = selection.collectorKind

    internal constructor(
        strategy: ProfileStrategy?,
        strategyReason: String,
        processWide: Boolean,
        ioUring: IoUringVisibility,
        pathResolution: PathResolutionQuality,
        stacks: StackAttribution,
        droppedEvents: Int,
        drainComplete: Boolean,
        environment: ProfileEnvironment,
        integrity: ProfileIntegrity,
    ) : this(
        selection =
            requireNotNull(strategy) { "strategy is required; use CollectorSelection for non-session collectors" }
                .let { CollectorSelection(it, it.toCollectorKind()) },
        strategyReason = strategyReason,
        processWide = processWide,
        ioUring = ioUring,
        pathResolution = pathResolution,
        stacks = stacks,
        droppedEvents = droppedEvents,
        drainComplete = drainComplete,
        environment = environment,
        integrity = integrity,
    )

    init {
        require(droppedEvents >= 0) { "Dropped event count must be nonnegative" }
        require(
            !integrity.complete ||
                (supportsCompleteEvidence(collectorKind, ioUring, pathResolution, droppedEvents, drainComplete, environment) && pathFailures.isEmpty()),
        ) { "Complete coverage contradicts persisted collector, drain, loss or path evidence" }
    }

    public val complete: Boolean get() = integrity.complete
    public val warnings: List<String> get() = integrity.warnings

    internal fun copy(
        strategy: ProfileStrategy? = this.strategy,
        strategyReason: String = this.strategyReason,
        processWide: Boolean = this.processWide,
        ioUring: IoUringVisibility = this.ioUring,
        pathResolution: PathResolutionQuality = this.pathResolution,
        stacks: StackAttribution = this.stacks,
        droppedEvents: Int = this.droppedEvents,
        drainComplete: Boolean = this.drainComplete,
        environment: ProfileEnvironment = this.environment,
        integrity: ProfileIntegrity = this.integrity,
    ): ProfilingCoverage =
        ProfilingCoverage(
            selection = CollectorSelection(strategy, strategy?.toCollectorKind() ?: this.collectorKind),
            strategyReason = strategyReason,
            processWide = processWide,
            ioUring = ioUring,
            pathResolution = pathResolution,
            stacks = stacks,
            droppedEvents = droppedEvents,
            drainComplete = drainComplete,
            environment = environment,
            integrity = integrity,
        )

    override fun equals(other: Any?): Boolean =
        other is ProfilingCoverage &&
            selection == other.selection &&
            strategyReason == other.strategyReason &&
            processWide == other.processWide &&
            ioUring == other.ioUring &&
            pathResolution == other.pathResolution &&
            stacks == other.stacks &&
            droppedEvents == other.droppedEvents &&
            drainComplete == other.drainComplete &&
            environment == other.environment &&
            integrity == other.integrity

    override fun hashCode(): Int =
        listOf(
            selection,
            strategyReason,
            processWide,
            ioUring,
            pathResolution,
            stacks,
            droppedEvents,
            drainComplete,
            environment,
            integrity,
        ).hashCode()

    /**
     * Operand diagnostics retained independently of the compatibility quality summary.
     */
    public val pathFailures: List<PathResolutionFailure>
        get() = integrity.pathFailures

    internal fun withPathFailures(failures: List<PathResolutionFailure>): ProfilingCoverage = copy(integrity = integrity.copy(pathFailures = failures))

    /** Internal warning augmentation preserves evidence independently of the new list projection. */
    internal fun withWarnings(
        warnings: List<String>,
        complete: Boolean = this.complete,
        drainComplete: Boolean = this.drainComplete,
    ): ProfilingCoverage =
        copy(
            drainComplete = drainComplete,
            integrity = integrity.copy(complete = complete, warnings = warnings, pathFailures = pathFailures),
        )

    public fun evidence(): ProfileEvidence =
        if (complete) {
            ProfileEvidence.Complete
        } else {
            ProfileEvidence.Incomplete(
                warnings.ifEmpty { listOf("profile is incomplete") },
            )
        }

    internal fun retainStricterPathResolution(prior: ProfilingCoverage): ProfilingCoverage {
        val kept = worsePath(pathResolution, prior.pathResolution)
        val failures = (pathFailures + prior.pathFailures).distinct()
        if (kept == pathResolution) return withPathFailures(failures)
        val extra =
            if (kept == PathResolutionQuality.FAILED ||
                kept == PathResolutionQuality.MIXED ||
                kept == PathResolutionQuality.TRUNCATED
            ) {
                listOf("prior USER_NOTIF path resolution was $kept")
            } else {
                emptyList()
            }
        return copy(
            pathResolution = kept,
            integrity = integrity.copy(
                complete = complete && kept !in incompletePathQualities,
                warnings = warnings + extra,
                pathFailures = failures,
            ),
        )
    }

    public companion object {
        private fun worsePath(
            a: PathResolutionQuality,
            b: PathResolutionQuality,
        ): PathResolutionQuality {
            val order =
                listOf(
                    PathResolutionQuality.NONE,
                    PathResolutionQuality.RESOLVED,
                    PathResolutionQuality.TRUNCATED,
                    PathResolutionQuality.MIXED,
                    PathResolutionQuality.FAILED,
                )
            return if (order.indexOf(b) > order.indexOf(a)) b else a
        }

        /** Used when [io.mazewall.profiler.api.BillOfBehavior.toPolicy] is called without coverage. */
        @JvmStatic
        public fun absent(): ProfilingCoverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.USER_NOTIF,
                strategyReason = "toPolicy() invoked without ProfilingCoverage",
                processWide = false,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.NONE,
                stacks = StackAttribution.SKIPPED,
                droppedEvents = 0,
                drainComplete = false,
                environment = ProfileEnvironment("unknown", EbpfLoad.Denied("unprobed")),
                integrity = ProfileIntegrity(false, listOf("coverage was not supplied")),
            )

        internal fun inferSubprocess(
            strategyReason: String,
            observations: List<ProfileObservation>,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
            deniedIoUringAttempts: Int = 0,
            extraWarnings: List<String> = emptyList(),
        ): ProfilingCoverage {
            val collectorKind = ProfileCollectorKind.SUBPROCESS_USER_NOTIF
            val ioUring = inferIoUring(observations, environment, deniedIoUringAttempts)
            val pathQuality = inferPaths(observations)
            val facts = analyzeObservations(collectorKind, observations, environment)
            val baseWarnings = inferWarnings(collectorKind, ioUring, pathQuality, droppedEvents, drainComplete, facts)
            val uringWarnings =
                if (deniedIoUringAttempts > 0) {
                    listOf("blocked $deniedIoUringAttempts io_uring syscall attempt(s) with -EPERM under SUBPROCESS_USER_NOTIF")
                } else {
                    emptyList()
                }
            val allWarnings = (baseWarnings + uringWarnings + extraWarnings).distinct()
            val complete =
                supportsCompleteEvidence(
                    collectorKind,
                    ioUring,
                    pathQuality,
                    droppedEvents,
                    drainComplete,
                    environment,
                ) && completeObservations(facts)
            val boundDigest =
                if (complete) {
                    io.mazewall.profiler.compiler.BobCompiler
                        .compileObservations(observations)
                        .evidenceDigest()
                } else {
                    null
                }
            return ProfilingCoverage(
                selection = CollectorSelection(collectorKind.toStrategyOrNull(), collectorKind),
                strategyReason = strategyReason,
                processWide = true,
                ioUring = ioUring,
                pathResolution = pathQuality,
                stacks = StackAttribution.SKIPPED,
                droppedEvents = droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
                integrity = ProfileIntegrity(complete, allWarnings, boundDigest, observations.flatMap { it.pathResolution.failures }),
            )
        }

        @JvmStatic
        public fun infer(
            strategy: ProfileStrategy,
            strategyReason: String,
            processWide: Boolean,
            stacks: StackAttribution,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
        ): ProfilingCoverage =
            infer(
                strategy = strategy,
                strategyReason = strategyReason,
                processWide = processWide,
                observations = emptyList(),
                stacks = stacks,
                droppedEvents = droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
            )

        internal fun infer(
            strategy: ProfileStrategy,
            strategyReason: String,
            processWide: Boolean,
            observations: List<ProfileObservation>,
            stacks: StackAttribution,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
        ): ProfilingCoverage =
            inferForCollector(
                strategy = strategy,
                collectorKind = strategy.toCollectorKind(),
                strategyReason = strategyReason,
                processWide = processWide,
                observations = observations,
                stacks = stacks,
                droppedEvents = droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
            )

        internal fun infer(
            collectorKind: ProfileCollectorKind,
            strategyReason: String,
            processWide: Boolean,
            observations: List<ProfileObservation>,
            stacks: StackAttribution,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
        ): ProfilingCoverage =
            inferForCollector(
                strategy = collectorKind.toStrategyOrNull(),
                collectorKind = collectorKind,
                strategyReason = strategyReason,
                processWide = processWide,
                observations = observations,
                stacks = stacks,
                droppedEvents = droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
            )

        private fun inferForCollector(
            strategy: ProfileStrategy?,
            collectorKind: ProfileCollectorKind,
            strategyReason: String,
            processWide: Boolean,
            observations: List<ProfileObservation>,
            stacks: StackAttribution,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
        ): ProfilingCoverage {
            val ioUring = inferIoUring(observations, environment)
            val pathQuality = inferPaths(observations)
            val facts = analyzeObservations(collectorKind, observations, environment)
            val warnings = inferWarnings(collectorKind, ioUring, pathQuality, droppedEvents, drainComplete, facts)
            val complete =
                supportsCompleteEvidence(collectorKind, ioUring, pathQuality, droppedEvents, drainComplete, environment) &&
                    completeObservations(facts)
            val boundDigest =
                if (complete) {
                    io.mazewall.profiler.compiler.BobCompiler
                        .compileObservations(observations)
                        .evidenceDigest()
                } else {
                    null
                }
            return ProfilingCoverage(
                selection = CollectorSelection(strategy, collectorKind),
                strategyReason = strategyReason,
                processWide = processWide,
                ioUring = ioUring,
                pathResolution = pathQuality,
                stacks = stacks,
                droppedEvents = droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
                integrity = ProfileIntegrity(complete, warnings, boundDigest, observations.flatMap { it.pathResolution.failures }),
            )
        }

        private fun analyzeObservations(
            collectorKind: ProfileCollectorKind,
            observations: List<ProfileObservation>,
            environment: ProfileEnvironment,
        ): InferenceFacts {
            val syscalls = observations.filterIsInstance<ProfileObservation.Syscall>()
            val uring = observations.filterIsInstance<ProfileObservation.IoUring>()
            return InferenceFacts(
                openat2Uninspected = syscalls.any {
                    it.name.uppercase(java.util.Locale.ROOT) in setOf("OPEN", "OPENAT", "OPENAT2") &&
                        it.paths.isNotEmpty() &&
                        it.openFlagsEvidence !is OpenFlagsEvidence.Complete
                },
                unknownOpenFlags = syscalls.mapNotNull { it.openFlagsEvidence as? OpenFlagsEvidence.Incomplete }.flatMap { it.unknownSymbols }.distinct(),
                uringOpenUninspected = uring.any { UringOp.parse(it.opcode) is UringOp.Open },
                hybridUnproven = collectorKind == ProfileCollectorKind.HYBRID_NO_URING && environment.ioUringDisabled != true,
                unparsedConnectCount = syscalls.count { it.name.uppercase(java.util.Locale.ROOT) == "CONNECT" },
                hasParsedConnect = observations.any { it is ProfileObservation.Connect },
                unmappedSyscalls = syscalls
                    .map { it.name.uppercase(java.util.Locale.ROOT) }
                    .filter {
                        io.mazewall.platform.syscall.Syscall
                        .tryParse(it) == null
                    }.distinct(),
                unenforceableUringOps = uring.filter { FsEffect.ofUring(UringOp.parse(it.opcode), it.paths) is FsEffect.Unenforceable }.map { it.opcode }.distinct(),
            )
        }

        private fun inferWarnings(
            collectorKind: ProfileCollectorKind,
            ioUring: IoUringVisibility,
            pathQuality: PathResolutionQuality,
            droppedEvents: Int,
            drainComplete: Boolean,
            facts: InferenceFacts,
        ): List<String> =
            inferTransportWarnings(collectorKind, ioUring, pathQuality, droppedEvents, drainComplete) +
                inferObservationWarnings(facts)

        private fun inferTransportWarnings(
            collectorKind: ProfileCollectorKind,
            ioUring: IoUringVisibility,
            pathQuality: PathResolutionQuality,
            droppedEvents: Int,
            drainComplete: Boolean,
        ): List<String> =
            buildList {
                if (ioUring == IoUringVisibility.BLIND) add("io_uring destinations were not observed; do not treat this BoB as an async path profile")
                if (!drainComplete) add("event drain did not complete")
                if (droppedEvents > 0) add("dropped $droppedEvents events")
                if (ioUring == IoUringVisibility.UNSEEN && collectorKind == ProfileCollectorKind.EBPF) add("eBPF did not observe io_uring; destinations are unproven")
                if (pathQuality in incompletePathQualities) add("one or more path-bearing events did not fully resolve a path")
            }

        private fun inferObservationWarnings(facts: InferenceFacts): List<String> = inferFlagWarnings(facts) + inferResolutionWarnings(facts)

        private fun inferFlagWarnings(facts: InferenceFacts): List<String> =
            buildList {
                if (facts.unknownOpenFlags.isNotEmpty()) add("unrecognized open flags: ${facts.unknownOpenFlags.joinToString(",")}")
                if (facts.openat2Uninspected) add("open flags were not observed completely; do not treat paths as a complete write profile")
                if (facts.uringOpenUninspected) add("io_uring open access mode was not observed")
                if (facts.hybridUnproven) add("HYBRID_NO_URING without evidence that io_uring was disabled")
            }

        private fun inferResolutionWarnings(facts: InferenceFacts): List<String> =
            buildList {
                if (facts.unparsedConnectCount > 0) {
                    val msg =
                        if (facts.hasParsedConnect) {
                            "${facts.unparsedConnectCount} CONNECT syscall(s) were observed without a parsed destination"
                        } else {
                            "CONNECT was observed without a parsed destination"
                        }
                    add(msg)
                }
                if (facts.unmappedSyscalls.isNotEmpty()) {
                    add("unmapped syscall observations cannot be compiled: ${facts.unmappedSyscalls.joinToString(",")}")
                }
                if (facts.unenforceableUringOps.isNotEmpty()) {
                    add("unenforceable io_uring opcodes were observed: ${facts.unenforceableUringOps.joinToString(",")}")
                }
            }

        private fun supportsCompleteEvidence(
            collectorKind: ProfileCollectorKind,
            ioUring: IoUringVisibility,
            pathQuality: PathResolutionQuality,
            droppedEvents: Int,
            drainComplete: Boolean,
            environment: ProfileEnvironment,
        ): Boolean =
            listOf(
                collectorKind != ProfileCollectorKind.HOTSPOT_AGENTLESS,
                drainComplete,
                droppedEvents == 0,
                ioUring != IoUringVisibility.BLIND,
                ioUring != IoUringVisibility.UNSEEN || collectorKind != ProfileCollectorKind.EBPF,
                collectorKind != ProfileCollectorKind.HYBRID_NO_URING || environment.ioUringDisabled == true,
                ioUring != IoUringVisibility.DISABLED_FOR_HYBRID || environment.ioUringDisabled == true,
                pathQuality !in incompletePathQualities,
            ).all { it }

        private fun completeObservations(facts: InferenceFacts): Boolean =
            listOf(
                !facts.openat2Uninspected,
                facts.unknownOpenFlags.isEmpty(),
                !facts.uringOpenUninspected,
                facts.unparsedConnectCount == 0,
                facts.unenforceableUringOps.isEmpty(),
                facts.unmappedSyscalls.isEmpty(),
            ).all { it }

        private data class InferenceFacts(
            val openat2Uninspected: Boolean,
            val unknownOpenFlags: List<String>,
            val uringOpenUninspected: Boolean,
            val hybridUnproven: Boolean,
            val unparsedConnectCount: Int,
            val hasParsedConnect: Boolean,
            val unmappedSyscalls: List<String>,
            val unenforceableUringOps: List<String>,
        )

        private val incompletePathQualities = setOf(
            PathResolutionQuality.FAILED,
            PathResolutionQuality.MIXED,
            PathResolutionQuality.TRUNCATED,
        )

        internal fun inferIoUring(
            observations: List<ProfileObservation>,
            environment: ProfileEnvironment,
            deniedIoUringAttempts: Int = 0,
        ): IoUringVisibility =
            when {
                observations.any { it is ProfileObservation.IoUring } -> IoUringVisibility.OBSERVED
                hasUringSyscall(observations) -> IoUringVisibility.BLIND
                environment.ioUringDisabled == true && deniedIoUringAttempts > 0 -> IoUringVisibility.BLOCKED
                environment.ioUringDisabled == true -> IoUringVisibility.DISABLED_FOR_HYBRID
                else -> IoUringVisibility.UNSEEN
            }

        private fun hasUringSyscall(observations: List<ProfileObservation>): Boolean =
            observations.any { obs ->
                obs is ProfileObservation.Syscall &&
                    obs.name.uppercase(java.util.Locale.ROOT) in ProfilerSyscallCatalog.IO_URING_SYSCALLS
            }

        private fun inferPaths(observations: List<ProfileObservation>): PathResolutionQuality {
            var resolved = false
            var failed = false
            var truncated = false
            for (observation in observations) {
                when (observation.pathResolution) {
                    PathResolution.NotApplicable -> Unit
                    is PathResolution.Resolved -> resolved = true
                    is PathResolution.Partial -> resolved = true
                    is PathResolution.Failed -> Unit
                }
                for (failure in observation.pathResolution.failures) {
                    when (failure.reason) {
                        PathResolutionFailure.Reason.VmReadDenied,
                        PathResolutionFailure.Reason.Missing,
                        PathResolutionFailure.Reason.DirFdUnresolved,
                        -> failed = true
                        PathResolutionFailure.Reason.Truncated -> truncated = true
                    }
                }
            }
            return when {
                failed && truncated -> PathResolutionQuality.MIXED
                failed -> PathResolutionQuality.FAILED
                truncated -> PathResolutionQuality.TRUNCATED
                resolved -> PathResolutionQuality.RESOLVED
                else -> PathResolutionQuality.NONE
            }
        }
    }
}

public class IncompleteProfileException(
    public val coverage: ProfilingCoverage,
    message: String = "Profile is incomplete (${coverage.warnings.joinToString("; ")}). " +
        "Retain diagnostics with result.toProfileDocumentJson() and resolve the collector's coverage gaps before policy conversion.",
) : MazewallException(message)
