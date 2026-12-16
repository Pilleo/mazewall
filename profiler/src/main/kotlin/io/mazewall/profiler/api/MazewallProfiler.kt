package io.mazewall.profiler.api

import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.collector.CollectorDrain
import io.mazewall.profiler.collector.EbpfCollector
import io.mazewall.profiler.collector.ObservationMerger
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.agent.AgentProfiler
import io.mazewall.profiler.internal.agent.AgentRunOutcome
import io.mazewall.profiler.internal.hotspot.HotSpotSessionFactory
import io.mazewall.profiler.internal.hotspot.RealHotSpotSessionFactory
import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

public data class ProfileOptions(
    val strategy: ProfileStrategy = ProfileStrategy.AUTO,
    val captureStacks: Boolean = true,
    val processWide: Boolean = false,
    val ioUringDisabled: Boolean? = null,
    /** Recorded eBPF sidecar log (`kind=uring ...`). Live attach is not implemented. */
    val ebpfEventLog: Path? = null,
)

/**
 * Application profiler: lambda workloads and strategy selection.
 * USER_NOTIF daemon sessions use [Profiler]. [Profiler.profile] is a facade over one session.
 * eBPF live attach fails closed.
 */
public class MazewallProfiler private constructor(
    private val options: ProfileOptions,
    private val environment: ProfileEnvironment,
    private val resolved: ProfileStrategy,
    private val reason: String,
    private val hotSpotOptions: HotSpotOptions?,
    private val hotSpotFactory: HotSpotSessionFactory,
    private val agentOptions: AgentOptions?,
    private val agentRunner: AgentCommandRunner,
) : AutoCloseable {
    private var closed = false
    private var lastSnapshot: ProfilingResult<Unit>? = null
    private var hotSpotSession: HotSpotProfilingSession? = null

    public fun <T> profile(block: () -> T): ProfilingResult<T> {
        check(!closed) { "MazewallProfiler is closed" }
        require(resolved != ProfileStrategy.TIER_E_AGENT) {
            "TIER_E_AGENT profiles a child JVM via profileCommand; it cannot observe the current JVM"
        }
        if (resolved == ProfileStrategy.HOTSPOT_AGENTLESS) {
            return profile(checkNotNull(hotSpotOptions) { "HotSpotOptions are required for workload profiling" }, block)
        }
        if (resolved == ProfileStrategy.EBPF) {
            return profileEbpfOnly(block)
        }
        val raw = Profiler.profile(options.processWide, options.captureStacks, block)
        return attachCoverage(raw)
    }

    /** Separate immutable configuration keeps existing ProfileOptions constructor/copy descriptors intact. */
    public fun <T> profile(
        hotSpotOptions: HotSpotOptions,
        block: () -> T,
    ): ProfilingResult<T> {
        check(!closed) { "MazewallProfiler is closed" }
        require(resolved == ProfileStrategy.HOTSPOT_AGENTLESS) { "HotSpotOptions require explicit HOTSPOT_AGENTLESS" }
        val pid = Pid(ProcessHandle.current().pid().toInt())
        return attach(pid, hotSpotOptions).use { session ->
            val value = block()
            val final = session.finish()
            lastSnapshot = final
            final.withValue(value)
        }
    }

    /** Profiles a child JVM started with the Tier E agent. Coverage is always incomplete. */
    public fun profileCommand(command: List<String>): ProfilingResult<Int> {
        check(!closed) { "MazewallProfiler is closed" }
        require(resolved == ProfileStrategy.TIER_E_AGENT) { "profileCommand requires explicit TIER_E_AGENT" }
        val selected = checkNotNull(agentOptions) { "AgentOptions are required" }
        val library = selected.agentLibrary
        require(library.toString().isNotBlank()) { "AgentOptions.agentLibrary must not be blank" }
        return withOptionalOwnedTempDir(selected.definitions) { definitions ->
            agentResult(agentRunner.run(library, definitions, command))
        }
    }

    /** Session owns its collector independently; keep target alive through finish and close the returned owner. */
    public fun attach(
        pid: Pid,
        hotSpotOptions: HotSpotOptions,
    ): HotSpotProfilingSession {
        check(!closed) { "MazewallProfiler is closed" }
        require(resolved == ProfileStrategy.HOTSPOT_AGENTLESS) { "Attach requires explicit HOTSPOT_AGENTLESS" }
        return hotSpotFactory.attach(pid, hotSpotOptions).also { hotSpotSession = it }
    }

    @Suppress("TooGenericExceptionCaught")
    private fun <T> withOptionalOwnedTempDir(
        explicitDefinitions: Path?,
        block: (Path) -> T,
    ): T {
        if (explicitDefinitions != null) return block(explicitDefinitions)
        val ownedDir = Files.createTempDirectory("tier-e-agent")
        var blockFailure: Throwable? = null
        try {
            val definitions = AgentProfiler.prepareOwnedFiles(ownedDir).definitions
            return block(definitions)
        } catch (failure: Throwable) {
            blockFailure = failure
            throw failure
        } finally {
            deleteOwnedTempDir(ownedDir, blockFailure)
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private fun deleteOwnedTempDir(
        ownedDir: Path,
        primaryFailure: Throwable?,
    ) {
        try {
            Files.walk(ownedDir).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        } catch (cleanupFailure: Throwable) {
            if (primaryFailure == null) throw cleanupFailure
            primaryFailure.addSuppressed(cleanupFailure)
        }
    }

    private fun agentResult(outcome: AgentRunOutcome): ProfilingResult<Int> {
        val stackProfile = linkedMapOf<TraceEvent, List<Array<StackTraceElement>>>()
        val mapped = mutableSetOf<Syscall>()
        for (event in outcome.collection.events) {
            val known = Syscall.entries.find { it.numberFor(Arch.current()) == event.syscallNumber }
            if (known != null) mapped += known
            val name = known?.name ?: "syscall_${event.syscallNumber}"
            val frames = event.frames.ifEmpty { listOf(event.className to event.methodName) }
            val trace = TraceEvent.Generic(Tid(event.tid), name, emptyList(), emptyList(), frames.map { "${it.first}.${it.second}" })
            val frame = frames.map { StackTraceElement(it.first, it.second, null, -1) }.toTypedArray()
            trace.jvmStackTrace = frame
            stackProfile[trace] = listOf(frame)
        }
        val coverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.TIER_E_AGENT,
                strategyReason = reason,
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.NONE,
                stacks = if (stackProfile.isEmpty()) StackAttribution.SKIPPED else StackAttribution.CAPTURED,
                droppedEvents =
                    outcome.collection.agentLosses
                        .coerceAtMost(Int.MAX_VALUE.toLong())
                        .toInt(),
                drainComplete = false,
                environment = environment,
                integrity = ProfileIntegrity(false, listOf("Tier E agent evidence is observational and cannot authorize a policy")),
            )
        return ProfilingResult(outcome.exitCode, BillOfBehavior(syscalls = mapped, stackProfile = stackProfile), stackProfile, coverage)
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
        val (value, drain) = collector.use { c ->
            val v = block()
            v to c.drain()
        }
        val bob = BobCompiler.compileObservations(drain.observations)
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
        return collector.use { it.drain() }
    }

    private fun <T> attachCoverage(raw: ProfilingResult<T>): ProfilingResult<T> {
        val fromUser =
            if (raw.observations.isNotEmpty()) {
                raw.observations
            } else {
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
            .copy(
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
            io.mazewall.enforcer.api.Policy.PURE_COMPUTE_UNSAFE.definition,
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
        public fun observeHotSpot(
            target: HotSpotObservationTarget,
            options: HotSpotOptions,
        ): HotSpotProfilingSession = RealHotSpotSessionFactory.observe(target, options)

        /** Profiles an external process tree starting from [spec] under ephemeral `USER_NOTIF` containment. */
        @io.mazewall.enforcer.api.MazewallExperimental
        @org.jetbrains.annotations.ApiStatus.Experimental
        @JvmStatic
        @JvmOverloads
        public fun profileProcess(
            spec: io.mazewall.enforcer.api.ProcessSandboxSpec,
            options: SubprocessProfileOptions = SubprocessProfileOptions.defaults(),
        ): ProfilingResult<SandboxedProcessOutcome> =
            io.mazewall.profiler.internal.engine.SubprocessProfileRunner
                .run(spec, options)

        public fun open(options: ProfileOptions = ProfileOptions()): MazewallProfiler {
            return open(options, null, RealHotSpotSessionFactory)
        }

        public fun open(
            options: ProfileOptions,
            hotSpotOptions: HotSpotOptions,
        ): MazewallProfiler {
            require(options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS) { "HotSpotOptions require explicit HOTSPOT_AGENTLESS" }
            return open(options, hotSpotOptions, RealHotSpotSessionFactory)
        }

        public fun open(
            options: ProfileOptions,
            agentOptions: AgentOptions,
        ): MazewallProfiler = open(options, agentOptions, LiveAgentCommandRunner)

        internal fun open(
            options: ProfileOptions,
            agentOptions: AgentOptions,
            runner: AgentCommandRunner,
        ): MazewallProfiler {
            require(options.strategy == ProfileStrategy.TIER_E_AGENT) { "AgentOptions require explicit TIER_E_AGENT" }
            return open(options, null, RealHotSpotSessionFactory, agentOptions, runner)
        }

        internal fun open(
            options: ProfileOptions,
            hotSpotOptions: HotSpotOptions?,
            factory: HotSpotSessionFactory,
            agentOptions: AgentOptions? = null,
            agentRunner: AgentCommandRunner = LiveAgentCommandRunner,
        ): MazewallProfiler {
            if (options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS) {
                require(options.processWide && options.captureStacks && options.ebpfEventLog == null && options.ioUringDisabled == null) {
                    "HotSpot requires processWide/captureStacks and supports no recorded-log or io_uring override"
                }
            }
            val admittedAgent =
                if (options.strategy == ProfileStrategy.TIER_E_AGENT) {
                    require(options.processWide && options.captureStacks && options.ebpfEventLog == null && options.ioUringDisabled == null) {
                        "TIER_E_AGENT requires processWide/captureStacks and supports no recorded-log or io_uring override"
                    }
                    requireNotNull(agentOptions) { "AgentOptions are required" }
                } else {
                    agentOptions
                }
            require(options.strategy != ProfileStrategy.STRACE) {
                "STRACE is not an operator session strategy. Use profile { } (USER_NOTIF). " +
                    "Descendant strace is an internal floor/lab probe, not a workload API."
            }
            require(options.strategy != ProfileStrategy.SUBPROCESS_USER_NOTIF) {
                "SUBPROCESS_USER_NOTIF profiles an external ProcessSandboxSpec; call MazewallProfiler.profileProcess(spec, options)."
            }
            val env = ProfileEnvironment(
                kernelRelease = runCatching { Files.readString(Path.of("/proc/sys/kernel/osrelease")).trim() }
                    .getOrElse { System.getProperty("os.version") ?: "unknown" },
                ebpfLoad = if (options.strategy == ProfileStrategy.HOTSPOT_AGENTLESS || options.strategy == ProfileStrategy.TIER_E_AGENT) {
                    EbpfLoad.Denied("parent unprobed; the selected collector admits actual authority")
                } else {
                    EbpfCapability.probe()
                },
                ioUringDisabled = options.ioUringDisabled,
            )
            val (resolved, reason) = resolve(options.strategy, env.ebpfLoad)
            return MazewallProfiler(options, env, resolved, reason, hotSpotOptions, factory, admittedAgent, agentRunner)
        }

        internal fun resolve(
            strategy: ProfileStrategy,
            load: EbpfLoad,
        ): Pair<ProfileStrategy, String> {
            return when (strategy) {
                ProfileStrategy.HOTSPOT_AGENTLESS -> ProfileStrategy.HOTSPOT_AGENTLESS to "explicit external HotSpot process-wide selected-event collector"
                ProfileStrategy.TIER_E_AGENT -> ProfileStrategy.TIER_E_AGENT to "explicit Tier E agent child-JVM collector"
                ProfileStrategy.USER_NOTIF ->
                    ProfileStrategy.USER_NOTIF to "explicit USER_NOTIF"
                ProfileStrategy.STRACE ->
                    ProfileStrategy.STRACE to "explicit STRACE"
                ProfileStrategy.SUBPROCESS_USER_NOTIF ->
                    ProfileStrategy.SUBPROCESS_USER_NOTIF to "explicit SUBPROCESS_USER_NOTIF"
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

internal fun interface AgentCommandRunner {
    public fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
    ): AgentRunOutcome
}

internal object LiveAgentCommandRunner : AgentCommandRunner {
    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
    ): AgentRunOutcome = AgentProfiler.runLive(agentLibrary, definitions, command)
}
