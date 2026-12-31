@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.profiler.jvmtiebpf.api

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.PathResolutionFailure
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileIntegrity
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.api.legacyPathResolution
import dev.mazewall.profiler.api.pathOperands
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.internal.decoder.SockaddrDecoder
import dev.mazewall.profiler.jvmtiebpf.agent.AgentProfiler
import dev.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
import dev.mazewall.profiler.jvmtiebpf.agent.ClassFileLineResolver
import dev.mazewall.profiler.jvmtiebpf.agent.JvmtiOnlyProfiler
import dev.mazewall.profiler.jvmtiebpf.agent.JvmtiUserNotifProfiler
import dev.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import dev.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/**
 * Child-JVM Tier E agent runner isolated from core `:profiler`.
 *
 * In `JVMTI_EBPF` and `JVMTI_ONLY` modes, results are always observational (`complete = false`).
 * In `JVMTI_USER_NOTIF` mode, syscall observations are kernel-authoritative via `:profiler`'s
 * `SUBPROCESS_USER_NOTIF` supervisor, while TLS stack descriptors remain untrusted tracee memory
 * requiring offline `corridor-plan` verification before enforcement.
 */
public class JvmtiEbpfProfiler private constructor(
    private val agentOptions: AgentOptions,
    private val agentRunner: AgentCommandRunner,
    private val environment: ProfileEnvironment,
) : AutoCloseable {
    private var closed = false

    /** Profiles a child JVM started with the configured agent backend. */
    public fun profileCommand(command: List<String>): ProfilingResult<Int> {
        check(!closed) { "JvmtiEbpfProfiler is closed" }
        val library = agentOptions.agentLibrary
        require(library.toString().isNotBlank()) { "AgentOptions.agentLibrary must not be blank" }
        if (agentOptions.collectionMode == AgentCollectionMode.JVMTI_USER_NOTIF) {
            require(agentOptions.definitions == null) {
                "AgentOptions.definitions is not supported in JVMTI_USER_NOTIF mode"
            }
            require(agentOptions.captureProfile == AgentOptions.DEFAULT_JVMTI_USER_NOTIF_CAPTURE_PROFILE) {
                "AgentOptions.captureProfile '${agentOptions.captureProfile}' is not supported in JVMTI_USER_NOTIF mode " +
                    "(expected '${AgentOptions.DEFAULT_JVMTI_USER_NOTIF_CAPTURE_PROFILE}')"
            }
            return JvmtiUserNotifProfiler.run(library, command, agentOptions.classpathEntries)
        }
        val profile = TierECaptureProfile.fromProperty(agentOptions.captureProfile)
        return withOptionalOwnedTempDir(agentOptions.definitions) { definitions ->
            agentResult(agentRunner.run(library, definitions, command, profile), command)
        }
    }

    // SUPPRESSION-RATIONALE: Captures primary failure (including Error) to attach temp-dir cleanup failures as suppressed before rethrowing.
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

    private fun deleteOwnedTempDir(
        ownedDir: Path,
        primaryFailure: Throwable?,
    ) {
        val cleanupFailure =
            dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                Files.walk(ownedDir).use { paths ->
                    paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
                }
            } ?: return
        if (primaryFailure == null) throw cleanupFailure
        primaryFailure.addSuppressed(cleanupFailure)
    }

    private fun agentResult(
        outcome: AgentRunOutcome,
        command: List<String>,
    ): ProfilingResult<Int> {
        val stackProfile = linkedMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()
        val observations = mutableListOf<ProfileObservation>()
        val resolverPaths = agentOptions.classpathEntries + ClassFileLineResolver.extractClasspathEntries(command)
        ClassFileLineResolver(resolverPaths).use { resolver ->
            for (event in outcome.collection.events) {
                if (event.frames.isEmpty()) continue
                val known = Syscall.entries.find { it.numberFor(Arch.current()) == event.syscallNumber }
                val name = known?.name ?: FALLBACK_X86_64_SYSCALL_NAMES[event.syscallNumber] ?: "syscall_${event.syscallNumber}"
                val frameNames =
                    event.frames.map { frame ->
                        val descriptor = frame.descriptor.ifBlank { "" }
                        val bci = frame.bytecodeLocation.takeIf { it >= 0L }?.toString() ?: ""
                        "${frame.className}.${frame.methodName}$descriptor@$bci"
                    }
                val supportsSockaddr = name.equals("CONNECT", ignoreCase = true) || name.equals("BIND", ignoreCase = true)
                val pathResolution = toPathResolution(name, event.operand)
                val connectResolution = toConnectResolution(supportsSockaddr, event.operand)
                val openHowFlags =
                    if (name.equals("OPENAT2", ignoreCase = true)) {
                        val openAt2 = event.operand as? CapturedOperand.OpenAt2
                        if (openAt2 != null && !openAt2.openHowReadFailed) openAt2.openHowFlags else null
                    } else {
                        null
                    }
                val resolvedEvent =
                    SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                        tid = Tid(event.tid),
                        syscallName = name,
                        args = event.args,
                        pathResolution = pathResolution,
                        connectResolution = connectResolution,
                        stackTrace = frameNames,
                        openHowFlags = openHowFlags,
                    )
                val trace = TraceEvent.fromSyscallEvent(resolvedEvent)
                attachAgentEvidence(trace, event)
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
        val billOfBehavior =
            BobCompiler
                .compileObservations(observations, allowIncompleteOpenFlags = true)
                .withStackProfile(stackProfile)
        val totalLosses = outcome.collection.agentLosses + outcome.collection.kernelLosses
        val isJvmtiOnly = agentOptions.collectionMode == AgentCollectionMode.JVMTI_ONLY
        val strategyReason =
            if (isJvmtiOnly) {
                "explicit unprivileged JVMTI-only collector (MZOB+MZSE joined by invocation_id; no eBPF; unhooked native/FFM syscalls unverified)"
            } else {
                "explicit JVMTI-eBPF agent child-JVM collector"
            }
        val completenessWarning =
            if (isJvmtiOnly) {
                "JVMTI-only evidence has no eBPF visibility into unhooked native/FFM syscalls and cannot authorize a policy"
            } else {
                "JVMTI-eBPF agent evidence is observational and cannot authorize a policy"
            }
        val inferred =
            ProfilingCoverage.infer(
                strategy = ProfileStrategy.EBPF,
                strategyReason = strategyReason,
                processWide = !isJvmtiOnly,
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
                        warnings = inferred.warnings + completenessWarning,
                    ),
            )
        return ProfilingResult(outcome.exitCode, billOfBehavior, stackProfile, coverage)
    }

    private fun attachAgentEvidence(
        trace: TraceEvent,
        event: dev.mazewall.profiler.jvmtiebpf.agent.AgentEvent,
    ) {
        event.transportProtocol?.let { trace.transportProtocol = it }
        event.execArgv?.let { argv ->
            if (trace is TraceEvent.Exec) {
                trace.attachExecArgvEvidence(ExecArgvResolution.Resolved(argv))
            }
        }
    }

    private fun toPathResolution(
        syscallName: String,
        operand: CapturedOperand,
    ): PathResolution =
        when (operand) {
            CapturedOperand.None -> legacyPathResolution(syscallName, emptyList())
            is CapturedOperand.Unknown -> {
                val expected = pathOperands(syscallName)
                if (expected.isEmpty()) {
                    PathResolution.NotApplicable
                } else {
                    PathResolution.Failed(
                        expected.indices.map { idx ->
                            PathResolutionFailure(
                                operandIndex = idx,
                                reason = PathResolutionFailure.Reason.Missing,
                                detail = "unknown eBPF operand kind ${operand.rawKind}",
                            )
                        },
                    )
                }
            }
            is CapturedOperand.SockAddr -> PathResolution.NotApplicable
            is CapturedOperand.Path -> singlePathResolution(operand, operandIndex = 0)
            is CapturedOperand.OpenAt2 ->
                singlePathResolution(
                    CapturedOperand.Path(
                        path = operand.path,
                        truncated = operand.pathTruncated,
                        readFailed = operand.pathReadFailed,
                    ),
                    operandIndex = 0,
                )
            is CapturedOperand.TwoPaths -> {
                val paths = mutableListOf<String>()
                val failures = mutableListOf<PathResolutionFailure>()
                listOf(operand.first, operand.second).forEachIndexed { index, part ->
                    val failure = pathFailure(part, index)
                    if (failure != null) {
                        failures += failure
                    } else {
                        paths += checkNotNull(part.path)
                    }
                }
                when {
                    failures.isEmpty() -> PathResolution.Resolved(paths)
                    paths.isEmpty() -> PathResolution.Failed(failures)
                    else -> PathResolution.Partial(paths, failures)
                }
            }
        }

    private fun singlePathResolution(
        operand: CapturedOperand.Path,
        operandIndex: Int,
    ): PathResolution {
        val failure = pathFailure(operand, operandIndex)
        return if (failure != null) {
            PathResolution.Failed(listOf(failure))
        } else {
            PathResolution.Resolved(listOf(checkNotNull(operand.path)))
        }
    }

    private fun pathFailure(
        operand: CapturedOperand.Path,
        operandIndex: Int,
    ): PathResolutionFailure? =
        when {
            operand.readFailed ->
                PathResolutionFailure(
                    operandIndex = operandIndex,
                    reason = PathResolutionFailure.Reason.VmReadDenied,
                    detail = "eBPF failed to read user path operand",
                )
            operand.truncated ->
                PathResolutionFailure(
                    operandIndex = operandIndex,
                    reason = PathResolutionFailure.Reason.Truncated,
                    detail = "eBPF path operand was truncated at ring buffer capacity",
                )
            operand.path == null ->
                PathResolutionFailure(
                    operandIndex = operandIndex,
                    reason = PathResolutionFailure.Reason.Missing,
                    detail = "eBPF path operand was absent",
                )
            !operand.path.startsWith('/') ->
                PathResolutionFailure(
                    operandIndex = operandIndex,
                    reason = PathResolutionFailure.Reason.DirFdUnresolved,
                    detail = "relative path operand cannot be resolved without dirfd/cwd",
                )
            else -> null
        }

    private fun toConnectResolution(
        isConnect: Boolean,
        operand: CapturedOperand,
    ): ConnectResolution {
        if (!isConnect) return ConnectResolution.NotApplicable
        return when (operand) {
            is CapturedOperand.SockAddr ->
                when {
                    operand.readFailed ->
                        ConnectResolution.Failed(
                            ConnectResolution.Reason.MEMORY_READ_FAILED,
                            "eBPF failed to read sockaddr operand",
                        )
                    operand.truncated ->
                        ConnectResolution.Failed(
                            ConnectResolution.Reason.TRUNCATED,
                            "eBPF sockaddr operand was truncated (${operand.originalLength}B)",
                        )
                    else -> {
                        val decoded = SockaddrDecoder.decode(operand.bytes)
                        if (decoded is ConnectResolution.NotApplicable) {
                            ConnectResolution.Failed(
                                ConnectResolution.Reason.INVALID_ARGUMENTS,
                                "CONNECT sockaddr had unspecified address family",
                            )
                        } else {
                            decoded
                        }
                    }
                }
            CapturedOperand.None,
            is CapturedOperand.Path,
            is CapturedOperand.TwoPaths,
            is CapturedOperand.OpenAt2,
            is CapturedOperand.Unknown,
            ->
                ConnectResolution.Failed(
                    ConnectResolution.Reason.NOT_CAPTURED,
                    "CONNECT destination was not captured",
                )
        }
    }

    override fun close() {
        closed = true
    }

    public companion object {
        private val FALLBACK_X86_64_SYSCALL_NAMES: Map<Int, String> =
            mapOf(
                4 to "STAT",
                6 to "LSTAT",
                21 to "ACCESS",
                262 to "NEWFSTATAT",
                269 to "FACCESSAT",
                439 to "FACCESSAT2",
                452 to "FCHMODAT2",
            )

        @JvmStatic
        public fun open(agentOptions: AgentOptions): JvmtiEbpfProfiler {
            val runner =
                when (agentOptions.collectionMode) {
                    AgentCollectionMode.JVMTI_EBPF -> LiveAgentCommandRunner
                    AgentCollectionMode.JVMTI_ONLY -> LiveJvmtiOnlyCommandRunner
                    AgentCollectionMode.JVMTI_USER_NOTIF -> UnusedUserNotifCommandRunner
                }
            return open(agentOptions, runner)
        }

        internal fun open(
            agentOptions: AgentOptions,
            runner: AgentCommandRunner,
        ): JvmtiEbpfProfiler {
            val kernelRelease =
                try {
                    Files.readString(Path.of("/proc/sys/kernel/osrelease")).trim()
                } catch (_: IOException) {
                    System.getProperty("os.version") ?: "unknown"
                } catch (_: SecurityException) {
                    System.getProperty("os.version") ?: "unknown"
                }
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

    fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile,
    ): AgentRunOutcome = run(agentLibrary, definitions, command)
}

internal object LiveAgentCommandRunner : AgentCommandRunner {
    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
    ): AgentRunOutcome = AgentProfiler.runLive(agentLibrary, definitions, command)

    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile,
    ): AgentRunOutcome = AgentProfiler.runLive(agentLibrary, definitions, command, captureProfile)
}

internal object LiveJvmtiOnlyCommandRunner : AgentCommandRunner {
    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
    ): AgentRunOutcome = JvmtiOnlyProfiler.runLive(agentLibrary, definitions, command)

    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile,
    ): AgentRunOutcome = JvmtiOnlyProfiler.runLive(agentLibrary, definitions, command, captureProfile)
}

internal object UnusedUserNotifCommandRunner : AgentCommandRunner {
    override fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
    ): AgentRunOutcome = error("JVMTI_USER_NOTIF dispatches directly to JvmtiUserNotifProfiler")
}
