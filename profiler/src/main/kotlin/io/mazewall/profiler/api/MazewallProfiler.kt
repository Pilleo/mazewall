@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.function.ThrowingRunnable
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.collector.CollectorDrain
import io.mazewall.profiler.collector.EbpfCollector
import io.mazewall.profiler.collector.ObservationMerger
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.UserNotifRunner
import io.mazewall.profiler.internal.hotspot.HotSpotSessionFactory
import io.mazewall.profiler.internal.hotspot.RealHotSpotSessionFactory
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit

public class ProfileOptions
    @JvmOverloads
    constructor(
        public val strategy: ProfileStrategy = ProfileStrategy.AUTO,
        public val captureStacks: Boolean = true,
        public val processWide: Boolean = false,
        public val ioUringDisabled: Boolean? = null,
        /** Recorded eBPF sidecar log (`kind=uring ...`). Live attach is not implemented. */
        public val ebpfEventLog: Path? = null,
    ) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ProfileOptions &&
                    strategy == other.strategy &&
                    captureStacks == other.captureStacks &&
                    processWide == other.processWide &&
                    ioUringDisabled == other.ioUringDisabled &&
                    ebpfEventLog == other.ebpfEventLog
            )

    override fun hashCode(): Int = java.util.Objects.hash(strategy, captureStacks, processWide, ioUringDisabled, ebpfEventLog)

    override fun toString(): String =
        "ProfileOptions(strategy=$strategy, captureStacks=$captureStacks, processWide=$processWide, " +
            "ioUringDisabled=${ioUringDisabled ?: "auto"}, ebpfEventLog=${ebpfEventLog ?: "none"})"

    public class Builder internal constructor() {
        private var strategy: ProfileStrategy = ProfileStrategy.AUTO
        private var captureStacks: Boolean = true
        private var processWide: Boolean = false
        private var ioUringDisabled: Boolean? = null
        private var ebpfEventLog: Path? = null

        public fun strategy(strategy: ProfileStrategy): Builder = apply { this.strategy = strategy }

        public fun captureStacks(captureStacks: Boolean): Builder = apply { this.captureStacks = captureStacks }

        public fun processWide(processWide: Boolean): Builder = apply { this.processWide = processWide }

        public fun ioUringDisabled(disabled: Boolean?): Builder = apply { this.ioUringDisabled = disabled }

        public fun ebpfEventLog(log: Path?): Builder = apply { this.ebpfEventLog = log }

        public fun build(): ProfileOptions =
            ProfileOptions(
                strategy = strategy,
                captureStacks = captureStacks,
                processWide = processWide,
                ioUringDisabled = ioUringDisabled,
                ebpfEventLog = ebpfEventLog,
            )
    }

    public companion object {
        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}

/**
 * Application profiler: lambda workloads and strategy selection.
 * USER_NOTIF daemon sessions use [Profiler]. [Profiler.profile] is a facade over one session.
 * eBPF live attach fails closed.
 */
private sealed interface ResolvedMode {
    val strategy: ProfileStrategy

    data class UserNotif(
        val hybridNoUring: Boolean,
    ) : ResolvedMode {
        override val strategy: ProfileStrategy
            get() = if (hybridNoUring) ProfileStrategy.HYBRID_NO_URING else ProfileStrategy.USER_NOTIF
    }

    data object Ebpf : ResolvedMode {
        override val strategy: ProfileStrategy = ProfileStrategy.EBPF
    }

    data class HotSpot(
        val options: HotSpotOptions?,
    ) : ResolvedMode {
        override val strategy: ProfileStrategy = ProfileStrategy.HOTSPOT_AGENTLESS
    }
}

public class MazewallProfiler private constructor(
    private val options: ProfileOptions,
    private val environment: ProfileEnvironment,
    private val mode: ResolvedMode,
    private val reason: String,
    private val hotSpotFactory: HotSpotSessionFactory,
    private val userNotifRunner: UserNotifRunner,
) : AutoCloseable {
    private val resolved: ProfileStrategy get() = mode.strategy
    private var closed = false
    private var lastSnapshot: ProfilingResult<Unit>? = null
    private var hotSpotSession: HotSpotProfilingSession? = null

    @JvmSynthetic
    public fun <T> profile(block: () -> T): ProfilingResult<T> {
        check(!closed) { "MazewallProfiler is closed" }
        return when (val current = mode) {
            is ResolvedMode.HotSpot ->
                profile(checkNotNull(current.options) { "HotSpotOptions are required for workload profiling" }, block)
            ResolvedMode.Ebpf -> profileEbpfOnly(block)
            is ResolvedMode.UserNotif -> attachCoverage(userNotifRunner.profile(options.processWide, options.captureStacks, block))
        }
    }

    /** Java-friendly overload for profiling a value-returning [Callable] (supports checked exceptions). */
    @Throws(Exception::class)
    public fun <T> profile(callable: Callable<T>): ProfilingResult<T> = profile(block = { callable.call() })

    /**
     * Java-friendly overload for profiling a void [ThrowingRunnable] (supports checked exceptions).
     *
     * SUPPRESSION-RATIONALE: [java-interop] Java void ThrowingRunnable overload exposes ProfilingResult<Void> rather than kotlin.Unit.
     */
    @Suppress("ForbiddenVoid")
    @Throws(Exception::class)
    public fun profile(action: ThrowingRunnable): ProfilingResult<Void?> =
        profile(
            block = {
                action.run()
                null
            },
        )

    /** Separate immutable configuration keeps existing ProfileOptions constructor/copy descriptors intact. */
    @JvmSynthetic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun <T> profile(
        hotSpotOptions: HotSpotOptions,
        block: () -> T,
    ): ProfilingResult<T> {
        check(!closed) { "MazewallProfiler is closed" }
        require(mode is ResolvedMode.HotSpot) { "HotSpotOptions require explicit HOTSPOT_AGENTLESS" }
        val pid = Pid(ProcessHandle.current().pid().toInt())
        return try {
            attach(pid, hotSpotOptions).use { session ->
                val value = block()
                val final = session.finish()
                lastSnapshot = final
                final.withValue(value)
            }
        } finally {
            hotSpotSession = null
        }
    }

    /** Java-friendly overload for profiling a value-returning [Callable] with [hotSpotOptions]. */
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun <T> profile(
        hotSpotOptions: HotSpotOptions,
        callable: Callable<T>,
    ): ProfilingResult<T> = profile(hotSpotOptions, block = { callable.call() })

    /**
     * Java-friendly overload for profiling a void [ThrowingRunnable] with [hotSpotOptions].
     *
     * SUPPRESSION-RATIONALE: [java-interop] Java void ThrowingRunnable overload exposes ProfilingResult<Void> rather than kotlin.Unit.
     */
    @Suppress("ForbiddenVoid")
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun profile(
        hotSpotOptions: HotSpotOptions,
        action: ThrowingRunnable,
    ): ProfilingResult<Void?> =
        profile(
            hotSpotOptions,
            block = {
                action.run()
                null
            },
        )

    /** Session owns its collector independently; keep target alive through finish and close the returned owner. */
    @MazewallExperimental
    @ApiStatus.Experimental
    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun attach(
        pid: Pid,
        hotSpotOptions: HotSpotOptions,
    ): HotSpotProfilingSession {
        check(!closed) { "MazewallProfiler is closed" }
        require(mode is ResolvedMode.HotSpot) { "Attach requires explicit HOTSPOT_AGENTLESS" }
        return hotSpotFactory.attach(pid, hotSpotOptions).also { hotSpotSession = it }
    }

    public fun snapshot(): ProfilingResult<Unit> = hotSpotSession?.snapshot() ?: lastSnapshot ?: ProfilingResult(Unit, BillOfBehavior(), emptyMap(), emptyCoverage())

    override fun close() {
        closed = true
    }

    private fun <T> profileEbpfOnly(block: () -> T): ProfilingResult<T> {
        val collector = EbpfCollector(
            load = environment.ebpfLoad,
            recordedLog = options.ebpfEventLog,
            liveAttach = options.ebpfEventLog == null,
        )
        collector.start()
        val (value, drain) = collector.retireAfter { c ->
            val v = block()
            v to c.drain()
        }
        val bob = BobCompiler.compileObservations(drain.observations, allowIncompleteOpenFlags = true)
        val coverage = ProfilingCoverage.infer(
            strategy = ProfileStrategy.EBPF,
            strategyReason = "$reason; recorded log is not contemporaneous with the profiled lambda",
            processWide = options.processWide,
            observations = drain.observations,
            stacks = StackAttribution.SKIPPED,
            droppedEvents = drain.droppedEvents,
            drainComplete = false,
            environment = environment,
        )
        val result = ProfilingResult(value, bob, emptyMap(), coverage, drain.observations)
        lastSnapshot = ProfilingResult(Unit, bob, emptyMap(), coverage, drain.observations)
        return result
    }

    private fun drainEbpf(liveIfMissing: Boolean): CollectorDrain {
        val collector = EbpfCollector(
            load = environment.ebpfLoad,
            recordedLog = options.ebpfEventLog,
            liveAttach = liveIfMissing && options.ebpfEventLog == null,
        )
        collector.start()
        return collector.retireAfter { it.drain() }
    }

    private fun <T> attachCoverage(raw: ProfilingResult<T>): ProfilingResult<T> {
        val fromUser = raw.observations.ifEmpty {
            inferObservationsFromBob(raw.behavior, raw.stackProfile.keys)
        }
        val drains = mutableListOf(
            CollectorDrain(
                observations = fromUser,
                droppedEvents = raw.coverage.droppedEvents,
                drainComplete = raw.coverage.drainComplete,
                ioUring = raw.coverage.ioUring,
            ),
        )
        var recordedObservations = emptyList<ProfileObservation>()
        if (options.ebpfEventLog != null) {
            val recorded = drainEbpf(liveIfMissing = false)
            recordedObservations = recorded.observations
            drains.add(recorded.copy(drainComplete = false))
        }
        val merged = ObservationMerger.merge(drains)
        val extraBob = BobCompiler.compileObservations(
            recordedObservations.filter { it.source == ObservationSource.EBPF },
            allowIncompleteOpenFlags = true,
        )
        val behavior = raw.behavior + extraBob
        val liveObservations = fromUser
        val inferred = ProfilingCoverage.infer(
            strategy = if (options.strategy == ProfileStrategy.HYBRID_NO_URING) {
                ProfileStrategy.HYBRID_NO_URING
            } else {
                ProfileStrategy.USER_NOTIF
            },
            strategyReason = reason,
            processWide = options.processWide,
            observations = liveObservations,
            stacks = if (options.captureStacks) StackAttribution.CAPTURED else StackAttribution.SKIPPED,
            droppedEvents = merged.droppedEvents,
            drainComplete = if (options.ebpfEventLog != null) false else merged.drainComplete,
            environment = environment,
        )
        val boundInferred =
            if (raw.observations.isEmpty() && options.ebpfEventLog == null && raw.coverage.matchesBehavior(raw.behavior)) {
                inferred.boundTo(behavior)
            } else {
                inferred
            }
        val result = raw
            .copyWithEvidence(
            behavior = behavior,
            coverage = boundInferred.retainStricterPathResolution(raw.coverage),
            observations = liveObservations + recordedObservations,
        ).withCoverageAugmentation(options.ebpfEventLog != null, untrappedMutations())
        lastSnapshot = ProfilingResult(
            Unit,
            result.behavior,
            result.stackProfile,
            result.coverage,
            result.observations,
        )
        return result
    }

    private fun untrappedMutations(): List<String> {
        // Audit the installed DEFAULT floor. Iterative path additions do not alter its syscall
        // set; an untrapped mutation must decertify coverage (issue-20260821-113000).
        val program = BpfFilter
            .build(
            Arch.current(),
            defaultProfilingFloor(),
            profilingMode = true,
        ).instructions
        return io.mazewall.profiler.compiler.MutationTrapAudit
            .untrapped(program, Arch.current())
    }

    private fun emptyCoverage(): ProfilingCoverage =
        ProfilingCoverage.infer(
            strategy = resolved,
            strategyReason = reason,
            processWide = options.processWide,
            observations = emptyList(),
            stacks = StackAttribution.SKIPPED,
            droppedEvents = 0,
            drainComplete = false,
            environment = environment,
        )

    public companion object {
        /** Observe an ordinary JVM without granting policy eligibility. Keep the target alive through finish. */
        @MazewallExperimental
        @ApiStatus.Experimental
        @JvmStatic
        public fun observeHotSpot(
            target: HotSpotObservationTarget,
            options: HotSpotOptions,
        ): HotSpotProfilingSession = RealHotSpotSessionFactory.observe(target, options)

        /** Wraps [delegate] to install a USER_NOTIF profiling filter on each worker task. */
        @JvmStatic
        public fun wrapExecutor(
            delegate: ExecutorService,
            vararg policies: Policy<*, Uncompiled>,
        ): ProfiledExecutor = Profiler.wrap(delegate, true, *policies)

        /** Wraps [delegate] with explicit stack-trace capture control. */
        @JvmStatic
        public fun wrapExecutor(
            delegate: ExecutorService,
            captureStackTraces: Boolean,
            vararg policies: Policy<*, Uncompiled>,
        ): ProfiledExecutor = Profiler.wrap(delegate, captureStackTraces, *policies)

        /** Drains active default USER_NOTIF sessions into pass-through mode. */
        @JvmStatic
        public fun shutdown() {
            Profiler.shutdown()
        }

        /** Profiles an external process tree starting from [spec] under ephemeral `USER_NOTIF` containment. */
        @MazewallExperimental
        @ApiStatus.Experimental
        @JvmStatic
        @JvmOverloads
        public fun profileProcess(
            spec: io.mazewall.enforcer.api.ProcessSandboxSpec,
            options: SubprocessProfileOptions = SubprocessProfileOptions.defaults(),
        ): ProfilingResult<SandboxedProcessOutcome> =
            io.mazewall.profiler.internal.engine.SubprocessProfileRunner
                .run(spec, options)

        @JvmStatic
        @JvmOverloads
        public fun open(options: ProfileOptions = ProfileOptions()): MazewallProfiler {
            return open(options, null, RealHotSpotSessionFactory)
        }

        @MazewallExperimental
        @ApiStatus.Experimental
        @JvmStatic
        public fun open(
            options: ProfileOptions,
            hotSpotOptions: HotSpotOptions,
        ): MazewallProfiler {
            require(options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS) { "HotSpotOptions require explicit HOTSPOT_AGENTLESS" }
            return open(options, hotSpotOptions, RealHotSpotSessionFactory)
        }

        internal fun open(
            options: ProfileOptions,
            hotSpotOptions: HotSpotOptions?,
            factory: HotSpotSessionFactory,
            userNotifRunner: UserNotifRunner = DefaultUserNotifRunner,
        ): MazewallProfiler {
            if (options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS) {
                require(options.processWide && options.captureStacks && options.ebpfEventLog == null && options.ioUringDisabled == null) {
                    "HotSpot requires processWide/captureStacks and supports no recorded-log or io_uring override"
                }
            }
            val env = ProfileEnvironment(
                kernelRelease = io.mazewall.profiler.internal
                    .readKernelRelease(),
                ebpfLoad = if (options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS) {
                    EbpfLoad.Denied("parent unprobed; the selected collector admits actual authority")
                } else {
                    EbpfCapability.probe()
                },
                ioUringDisabled = options.ioUringDisabled,
            )
            val (resolved, reason) = resolve(options.strategy, env.ebpfLoad)
            val mode = when (resolved) {
                ProfileStrategy.HOTSPOT_AGENTLESS -> ResolvedMode.HotSpot(hotSpotOptions)
                ProfileStrategy.EBPF -> ResolvedMode.Ebpf
                ProfileStrategy.HYBRID_NO_URING -> ResolvedMode.UserNotif(hybridNoUring = true)
                ProfileStrategy.USER_NOTIF -> ResolvedMode.UserNotif(hybridNoUring = false)
                ProfileStrategy.AUTO ->
                    error("Unexpected strategy resolved for MazewallProfiler session: $resolved")
            }
            return MazewallProfiler(options, env, mode, reason, factory, userNotifRunner)
        }

        internal fun resolve(
            strategy: ProfileStrategy,
            load: EbpfLoad,
        ): Pair<ProfileStrategy, String> {
            return when (strategy) {
                ProfileStrategy.HOTSPOT_AGENTLESS -> ProfileStrategy.HOTSPOT_AGENTLESS to "explicit external HotSpot process-wide selected-event collector"
                ProfileStrategy.USER_NOTIF ->
                    ProfileStrategy.USER_NOTIF to "explicit USER_NOTIF"
                ProfileStrategy.HYBRID_NO_URING ->
                    ProfileStrategy.HYBRID_NO_URING to "USER_NOTIF with io_uring disabled by the operator"
                ProfileStrategy.EBPF ->
                    when (load) {
                        is EbpfLoad.Available ->
                            ProfileStrategy.EBPF to "CAP_BPF in init ns; live attach not implemented, recorded log supported"
                        is EbpfLoad.UserNamespaceRoot ->
                            ProfileStrategy.EBPF to "uid 0 in a user namespace cannot load tracing eBPF"
                        is EbpfLoad.Denied ->
                            ProfileStrategy.EBPF to "eBPF unavailable: ${load.reason}"
                    }
                ProfileStrategy.AUTO ->
                    ProfileStrategy.USER_NOTIF to when (load) {
                        is EbpfLoad.Available ->
                            "AUTO: eBPF capabilities present but live attach is not implemented; USER_NOTIF"
                        is EbpfLoad.UserNamespaceRoot ->
                            "AUTO: user-namespace root cannot load eBPF; USER_NOTIF"
                        is EbpfLoad.Denied ->
                            "AUTO: eBPF unavailable (${load.reason}); USER_NOTIF"
                    }
            }
        }

        internal fun inferObservationsFromBob(
            behavior: BillOfBehavior,
            events: Set<TraceEvent>,
        ): List<ProfileObservation> {
            if (events.isNotEmpty()) {
                return events.map { ProfileObservation.fromTraceEvent(it) }
            }
            return bobToSynthetic(behavior)
        }

        private fun bobToSynthetic(behavior: BillOfBehavior): List<ProfileObservation> {
            val corr = ObservationCorrelation(
                0,
                io.mazewall.platform.lifecycle
                .Tid(0),
            )
            val out = mutableListOf<ProfileObservation>()
            for (sc in behavior.syscalls) {
                out.add(ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, sc.name))
            }
            for (op in behavior.ioUringOps) {
                out.add(ProfileObservation.IoUring(corr, ObservationSource.EBPF, op))
            }
            for (c in behavior.connects) {
                out.add(ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, c))
            }
            return out
        }
    }
}

private object DefaultUserNotifRunner : UserNotifRunner {
    override fun <T> profile(
        processWide: Boolean,
        captureStackTraces: Boolean,
        block: () -> T,
    ): ProfilingResult<T> = Profiler.profile(processWide, captureStackTraces, block)
}
