package io.mazewall.profiler.jvmtiebpf.api

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.jvmtiebpf.agent.AgentProfiler
import io.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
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
            agentResult(agentRunner.run(library, definitions, command))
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

    private fun agentResult(outcome: AgentRunOutcome): ProfilingResult<Int> {
        val stackProfile = linkedMapOf<TraceEvent, List<Array<StackTraceElement>>>()
        val mapped = mutableSetOf<Syscall>()
        for (event in outcome.collection.events) {
            val known = Syscall.entries.find { it.numberFor(Arch.current()) == event.syscallNumber }
            if (known != null) mapped += known
            val name = known?.name ?: "syscall_${event.syscallNumber}"
            val frames = event.frames.ifEmpty { listOf(event.className to event.methodName) }
            val trace = TraceEvent.Generic(Tid(event.tid), name, emptyList(), emptyList(), frames.map { "${it.first}.${it.second}" })
            val stackFrames = frames.map { StackTraceElement(it.first, it.second, null, -1) }.toTypedArray()
            trace.jvmStackTrace = stackFrames
            stackProfile[trace] = listOf(stackFrames)
        }
        val coverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.EBPF,
                strategyReason = "explicit Tier E agent child-JVM collector",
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
