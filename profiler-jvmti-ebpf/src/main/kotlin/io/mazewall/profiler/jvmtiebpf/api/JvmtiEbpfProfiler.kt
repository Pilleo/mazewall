package io.mazewall.profiler.jvmtiebpf.api

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.jvmtiebpf.agent.AgentProfiler
import io.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
import io.mazewall.profiler.jvmtiebpf.agent.ClassFileLineResolver
import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/** Child-JVM Tier E agent runner isolated from core `:profiler`. Results are always observational (`complete = false`). */
public class JvmtiEbpfProfiler private constructor(
    private val agentOptions: AgentOptions,
    private val agentRunner: AgentCommandRunner,
    private val environment: ProfileEnvironment,
) : AutoCloseable {
    private var closed = false

    /** Profiles a child JVM started with the Tier E agent. Coverage is always incomplete. */
    public fun profileCommand(command: List<String>): ProfilingResult<Int> {
        check(!closed) { "JvmtiEbpfProfiler is closed" }
        val library = agentOptions.agentLibrary
        require(library.toString().isNotBlank()) { "AgentOptions.agentLibrary must not be blank" }
        return withOptionalOwnedTempDir(agentOptions.definitions) { definitions ->
            agentResult(agentRunner.run(library, definitions, command), command)
        }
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

    private fun agentResult(
        outcome: AgentRunOutcome,
        command: List<String>,
    ): ProfilingResult<Int> {
        val stackProfile = linkedMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()
        val observations = mutableListOf<ProfileObservation>()
        val mapped = mutableSetOf<Syscall>()
        val resolverPaths = agentOptions.classpathEntries + ClassFileLineResolver.extractClasspathEntries(command)
        ClassFileLineResolver(resolverPaths).use { resolver ->
            for (event in outcome.collection.events) {
                if (event.frames.isEmpty()) continue
                val known = Syscall.entries.find { it.numberFor(Arch.current()) == event.syscallNumber }
                if (known != null) mapped += known
                val name = known?.name ?: "syscall_${event.syscallNumber}"
                val trace =
                    TraceEvent.Generic(
                        Tid(event.tid),
                        name,
                        event.args,
                        emptyList(),
                        event.frames.map { "${it.className}.${it.methodName}" },
                    )
                val stackFrames =
                    event.frames
                        .map { frame ->
                            val location =
                                resolver.resolve(
                                    frame.className,
                                    frame.methodName,
                                    frame.descriptor,
                                    frame.bytecodeLocation,
                                    frame.kind,
                                )
                            StackTraceElement(frame.className, frame.methodName, location.fileName, location.lineNumber)
                        }.toTypedArray()
                trace.jvmStackTrace = stackFrames
                trace.stackFrameDetails =
                    event.frames.map { frame ->
                        StackFrameDetail(
                            descriptor = frame.descriptor.ifBlank { null },
                            bci = frame.bytecodeLocation.takeIf { it >= 0L },
                        )
                    }
                stackProfile.getOrPut(trace) { mutableListOf() }.add(stackFrames)
                observations += ProfileObservation.fromTraceEvent(trace, ObservationSource.EBPF)
            }
        }
        val totalLosses = outcome.collection.agentLosses + outcome.collection.kernelLosses
        val inferred =
            ProfilingCoverage.infer(
                strategy = ProfileStrategy.EBPF,
                strategyReason = "explicit JVMTI-eBPF agent child-JVM collector",
                processWide = true,
                observations = observations,
                stacks = if (stackProfile.isEmpty()) StackAttribution.SKIPPED else StackAttribution.CAPTURED,
                droppedEvents = totalLosses.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                drainComplete = false,
                environment = environment,
            )
        val coverage =
            ProfilingCoverage(
                strategy = inferred.strategy,
                strategyReason = inferred.strategyReason,
                processWide = inferred.processWide,
                ioUring = inferred.ioUring,
                pathResolution = inferred.pathResolution,
                stacks = inferred.stacks,
                droppedEvents = inferred.droppedEvents,
                drainComplete = false,
                environment = environment,
                integrity =
                    ProfileIntegrity(
                        complete = false,
                        warnings = inferred.warnings + "JVMTI-eBPF agent evidence is observational and cannot authorize a policy",
                    ),
            )
        return ProfilingResult(outcome.exitCode, BillOfBehavior(syscalls = mapped, stackProfile = stackProfile), stackProfile, coverage)
    }

    override fun close() {
        closed = true
    }

    public companion object {
        @JvmStatic
        public fun open(agentOptions: AgentOptions): JvmtiEbpfProfiler = open(agentOptions, LiveAgentCommandRunner)

        internal fun open(
            agentOptions: AgentOptions,
            runner: AgentCommandRunner,
        ): JvmtiEbpfProfiler {
            val kernelRelease =
                runCatching { Files.readString(Path.of("/proc/sys/kernel/osrelease")).trim() }
                    .getOrElse { System.getProperty("os.version") ?: "unknown" }
            val env = ProfileEnvironment(
                kernelRelease = kernelRelease,
                ebpfLoad = EbpfLoad.Denied("parent unprobed; the selected collector admits actual authority"),
                ioUringDisabled = null,
            )
            return JvmtiEbpfProfiler(agentOptions, runner, env)
        }
    }
}

internal fun interface AgentCommandRunner {
    fun run(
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
