package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.profiler.api.EbpfCapability
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import dev.mazewall.profiler.jvmtiebpf.attribution.ResolutionStatus
import dev.mazewall.profiler.jvmtiebpf.attribution.SessionEpoch
import dev.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEOptions
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEProfilerSession
import dev.mazewall.profiler.jvmtiebpf.daemon.ElfSymbolOffset
import dev.mazewall.profiler.jvmtiebpf.daemon.TierEProcessIdentityVerifier
import dev.mazewall.profiler.jvmtiebpf.engine.TierEbpfEngine
import dev.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/** Child-JVM Tier E agent collection. The result is observational and never policy-eligible. */
internal object AgentProfiler {
    internal const val SESSION_TAG: Int = 0x4d5a
    private const val SESSION_HEX_RADIX: Int = 16
    private const val POLL_WAIT_MILLIS = 50L

    internal fun agentPathArgument(
        agentLibrary: Path,
        definitions: Path,
    ): String {
        requireTokenPath(agentLibrary, "agent library")
        requireTokenPath(definitions, "definitions")
        return "-agentpath:$agentLibrary=session=${sessionHex()},session-bound-definitions,definitions=$definitions,mode=full-stream"
    }

    internal fun agentPathArgument(
        agentLibrary: Path,
        definitions: Path,
        readyGate: Path,
    ): String {
        requireTokenPath(readyGate, "ready gate")
        return agentPathArgument(agentLibrary, definitions) + ",ready-gate=$readyGate"
    }

    internal fun agentPathArgument(
        agentLibrary: Path,
        definitions: Path,
        readyGate: Path,
        captureProfile: TierECaptureProfile,
    ): String {
        val base = agentPathArgument(agentLibrary, definitions, readyGate)
        val option = captureProfile.agentOption
        return if (option == null) base else "$base,$option"
    }

    internal fun prepareOwnedFiles(parent: Path): OwnedAgentFiles {
        require(Files.isDirectory(parent)) { "agent work directory must exist" }
        return OwnedAgentFiles(parent.resolve("definitions.mzse"), parent.resolve("ready"))
    }

    @Suppress("TooGenericExceptionCaught") // A failed attach must kill the child, including Error, or it stays blocked on the ready gate.
    internal fun run(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        start: (List<String>) -> AgentWorkload,
        openCollector: (Int) -> AgentCollector,
        markerOffset: (Path) -> Long,
        readyGate: Path? = null,
        captureProfile: TierECaptureProfile = TierECaptureProfile.Full,
    ): AgentRunOutcome {
        require(command.isNotEmpty()) { "agent command must be non-empty" }
        requireTokenPath(agentLibrary, "agent library")
        requireTokenPath(definitions, "definitions")
        val argument =
            if (readyGate == null) {
                val base = agentPathArgument(agentLibrary, definitions)
                captureProfile.agentOption?.let { "$base,$it" } ?: base
            } else {
                agentPathArgument(agentLibrary, definitions, readyGate, captureProfile)
            }
        val offset = markerOffset(agentLibrary)
        require(offset >= 0) { "marker offset must be non-negative" }
        val workload = start(listOf(command.first(), argument) + command.drop(1))
        try {
            val collection =
                openCollector(workload.pid).use { collector ->
                    collector.attach(workload.pid, agentLibrary, offset)
                    if (!workload.isAlive()) error("target exited before attach")
                    if (readyGate != null) Files.writeString(readyGate, "ready\n")
                    while (workload.isAlive()) {
                        collector.poll()
                        workload.waitMillis(POLL_WAIT_MILLIS)
                    }
                    collector.poll()
                    collector.finish(definitions, producerClosed = true)
                }
            return AgentRunOutcome(workload.exitCode(), collection)
        } catch (failure: Throwable) {
            if (workload.isAlive()) workload.destroy()
            throw failure
        }
    }

    internal fun runLive(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile = TierECaptureProfile.Full,
    ): AgentRunOutcome {
        require(Files.isRegularFile(agentLibrary)) { "agent library must be an existing file" }
        require(definitions.parent != null && Files.isDirectory(definitions.parent)) { "definitions directory must exist" }
        require(!Files.exists(definitions)) { "definitions file already exists" }
        requireCollectorAuthority(EbpfCapability.probe())
        val pidNamespace =
            when (val resolved = HostPidGate.resolveNamespaceFromProc()) {
                PidNamespaceResolution.Initial -> null
                is PidNamespaceResolution.Container -> resolved.identity
            }
        val readyGate = definitions.resolveSibling("ready")
        require(!Files.exists(readyGate)) { "ready gate already exists" }
        return run(
            agentLibrary,
            definitions,
            command,
            start = { argv -> ProcessAgentWorkload(ProcessBuilder(argv).inheritIO().start()) },
            openCollector = { pid -> openLiveCollector(pid, agentLibrary, pidNamespace) },
            markerOffset = { agent -> ElfSymbolOffset.resolve(agent, "mazewall_stack_marker") },
            readyGate = readyGate,
            captureProfile = captureProfile,
        )
    }

    internal fun requireCollectorAuthority(load: EbpfLoad) {
        val reason =
            when (load) {
                EbpfLoad.Available -> null
                EbpfLoad.UserNamespaceRoot -> "uid 0 inside a user namespace cannot load tracing eBPF"
                is EbpfLoad.Denied -> load.reason
            }
        require(reason == null) { "jvmti-ebpf-agent cannot load tracing eBPF: ${reason ?: "unknown"}" }
    }

    internal fun verifyTargetBinary(
        pid: Int,
        agentLibrary: Path,
        pidNamespace: PidNamespaceIdentity?,
        verifyBinary: (Int, Path) -> UprobeBinaryVerification = UprobeBinaryVerifier::verifyMappedBinary,
    ) {
        when (val result = verifyBinary(pid, agentLibrary)) {
            is UprobeBinaryVerification.Matched -> Unit
            is UprobeBinaryVerification.NotMapped ->
                error(
                    "Target pid $pid does not map agent library $agentLibrary " +
                        "(expected dev=${result.expectedDev}, ino=${result.expectedIno}; checked=${result.checkedMappings})",
                )
            is UprobeBinaryVerification.Unreadable ->
                if (pidNamespace != null) {
                    error("Cannot verify mapped agent library $agentLibrary for container pid $pid: ${result.reason}")
                }
        }
    }

    private fun openLiveCollector(
        pid: Int,
        agentLibrary: Path,
        pidNamespace: PidNamespaceIdentity?,
    ): AgentCollector {
        verifyTargetBinary(pid, agentLibrary, pidNamespace)
        val epoch = TierEProcessIdentityVerifier.observeLinuxIncarnation(pid) ?: error("target exited before attach")
        val session =
            TierEProfilerSession(
                TierEbpfEngine(RealNativeEngine),
                epoch,
                TierEOptions(captureOperands = true, pidNamespace = pidNamespace),
                configuredSessionEpoch = SessionEpoch(SESSION_TAG.toLong()),
            )
        return SessionAgentCollector(session)
    }

    private fun sessionHex(): String = SESSION_TAG.toString(SESSION_HEX_RADIX)

    // Comma splits agent options; whitespace splits the daemon command.
    private fun requireTokenPath(
        path: Path,
        label: String,
    ) {
        require(path.isAbsolute) { "$label must be absolute" }
        val text = path.toString()
        require(!text.contains(',') && !text.contains('%') && text.none(Char::isWhitespace)) {
            "$label must not contain a comma, percent, or whitespace"
        }
    }
}

internal data class OwnedAgentFiles(
    val definitions: Path,
    val readyGate: Path,
)

internal data class AgentRunOutcome(
    val exitCode: Int,
    val collection: AgentCollection,
)

internal data class AgentFrame(
    val className: String,
    val methodName: String,
    val descriptor: String = "",
    val bytecodeLocation: Long = -1L,
    val kind: ManagedFrameKind = ManagedFrameKind.JAVA,
)

internal data class AgentEvent(
    val syscallNumber: Int,
    val tid: Int,
    val args: List<Long> = emptyList(),
    val frames: List<AgentFrame>,
    val operand: CapturedOperand = CapturedOperand.None,
    val transportProtocol: ObservedTransportProtocol? = null,
    val execArgv: List<String>? = null,
)

internal data class AgentCollection(
    val resolvedSyscalls: Int,
    val events: List<AgentEvent> = emptyList(),
    val agentLosses: Long = 0,
    val kernelLosses: Long = 0,
)

internal fun finishCollection(
    session: TierEProfilerSession,
    definitions: Path,
    producerClosed: Boolean,
): AgentCollection {
    val result = session.finish(definitions, producerClosed)
    val agentLosses = AgentDefinitionFile.read(definitions).agentLosses
    val kernelLosses = (result.integrity.observedLosses - agentLosses).coerceAtLeast(0L)
    val resolved = result.syscalls.filter { it.resolutionStatus == ResolutionStatus.RESOLVED }
    val events =
        resolved.mapNotNull { syscall ->
            val captured = syscall.stackDefinition?.frames.orEmpty()
            if (captured.isEmpty()) return@mapNotNull null
            AgentEvent(
                syscallNumber = syscall.observation.syscallNumber,
                tid = syscall.observation.task.tid,
                args = syscall.observation.args.toList(),
                frames =
                    captured.map { frame ->
                        AgentFrame(
                            className = frame.className,
                            methodName = frame.methodName,
                            descriptor = frame.descriptor,
                            bytecodeLocation = frame.bytecodeLocation,
                            kind = frame.kind,
                        )
                    },
                operand = syscall.observation.operand,
            )
        }
    return AgentCollection(resolved.size, events, agentLosses, kernelLosses)
}

internal interface AgentWorkload {
    val pid: Int

    fun isAlive(): Boolean

    fun waitMillis(timeoutMillis: Long)

    fun exitCode(): Int

    fun destroy()
}

internal interface AgentCollector : AutoCloseable {
    fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    )

    fun poll()

    fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection
}

private class ProcessAgentWorkload(
    private val process: Process,
) : AgentWorkload {
    override val pid: Int = process.pid().also { require(it in 1..Int.MAX_VALUE.toLong()) { "target pid is outside the collector range" } }.toInt()

    override fun isAlive(): Boolean = process.isAlive

    override fun waitMillis(timeoutMillis: Long) {
        process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)
    }

    override fun exitCode(): Int = process.exitValue()

    override fun destroy() {
        process.destroyForcibly()
        process.waitFor(1, TimeUnit.SECONDS)
    }
}

private class SessionAgentCollector(
    private val session: TierEProfilerSession,
) : AgentCollector {
    override fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) {
        session.installAndAttach(pid, AgentProfiler.SESSION_TAG, agentLibrary, markerOffset)
    }

    override fun poll() {
        session.poll()
    }

    override fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection = finishCollection(session, definitions, producerClosed)

    override fun close() {
        session.close()
    }
}
