package io.mazewall.profiler.jvmtiebpf.agent

import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import io.mazewall.profiler.jvmtiebpf.attribution.OpenBoundaryFile
import io.mazewall.profiler.jvmtiebpf.attribution.SessionEpoch
import io.mazewall.profiler.jvmtiebpf.attribution.StackDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import io.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import java.nio.file.Files
import java.nio.file.Path

/**
 * Unprivileged pure-JVMTI child-JVM collector using `MZOB` (`open-boundary=`) joined strictly by
 * `invocation_id` to `MZSE` (`session-bound-definitions`, `definitions=`).
 *
 * Requires no eBPF, no `CAP_BPF`, no `HostPidGate`, no `ElfSymbolOffset`, and no `ready-gate`.
 * Unhooked native/FFM syscalls are invisible, so results are always observational and never policy-eligible.
 */
internal object JvmtiOnlyProfiler {
    private const val SESSION_TAG: Int = AgentProfiler.SESSION_TAG
    private const val SESSION_HEX_RADIX: Int = 16
    private const val AT_FDCWD: Long = -100L
    private const val DEFAULT_CAPTURE_PROFILE: String = "jdk25-unix-openat0"

    internal fun defaultCaptureProfile(): TierECaptureProfile = TierECaptureProfile.fromProperty(DEFAULT_CAPTURE_PROFILE)

    internal fun agentPathArgument(
        agentLibrary: Path,
        definitions: Path,
        openBoundary: Path,
        captureProfile: TierECaptureProfile = defaultCaptureProfile(),
    ): String {
        requireTokenPath(agentLibrary, "agent library")
        requireTokenPath(definitions, "definitions")
        requireTokenPath(openBoundary, "open boundary")
        val sessionHex = SESSION_TAG.toString(SESSION_HEX_RADIX)
        val base =
            "-agentpath:$agentLibrary=session=$sessionHex,session-bound-definitions," +
                "definitions=$definitions,open-boundary=$openBoundary,mode=full-stream"
        val option = captureProfile.agentOption
        return if (option == null) base else "$base,$option"
    }

    internal fun runLive(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile = defaultCaptureProfile(),
    ): AgentRunOutcome {
        require(command.isNotEmpty()) { "agent command must be non-empty" }
        require(Files.isRegularFile(agentLibrary)) { "agent library must be an existing file" }
        require(definitions.parent != null && Files.isDirectory(definitions.parent)) { "definitions directory must exist" }
        require(!Files.exists(definitions)) { "definitions file already exists" }
        val openBoundary = definitions.resolveSibling("${definitions.fileName}.mzob")
        require(!Files.exists(openBoundary)) { "open-boundary file already exists" }
        val argument = agentPathArgument(agentLibrary, definitions, openBoundary, captureProfile)
        val argv = listOf(command.first(), argument) + command.drop(1)
        val process = ProcessBuilder(argv).inheritIO().start()
        val exitCode = process.waitFor()
        if (!Files.isRegularFile(definitions)) {
            error("JVMTI-only child exited ($exitCode) without writing definitions file $definitions")
        }
        if (!Files.isRegularFile(openBoundary)) {
            error("JVMTI-only child exited ($exitCode) without writing open-boundary file $openBoundary")
        }
        val collection =
            joinArtifacts(
                definitions = definitions,
                openBoundary = openBoundary,
                expectedSessionEpoch = SessionEpoch(SESSION_TAG.toLong()),
                arch = Arch.current(),
            )
        return AgentRunOutcome(exitCode, collection)
    }

    /**
     * Joins `MZOB` records to `MZSE v2` stack definitions strictly by [InvocationId] (never timestamps).
     * Records whose `invocation_id` is absent, has no stack definition, or has an unrepresentable
     * syscall number for [arch] are counted as losses so they cannot vanish silently.
     */
    internal fun joinArtifacts(
        definitions: Path,
        openBoundary: Path,
        expectedSessionEpoch: SessionEpoch = SessionEpoch(SESSION_TAG.toLong()),
        arch: Arch = Arch.current(),
    ): AgentCollection {
        val defContents = AgentDefinitionFile.readForSession(definitions, expectedSessionEpoch)
        val obContents = OpenBoundaryFile.read(openBoundary)
        require(obContents.header.session == expectedSessionEpoch.value) {
            "open-boundary session ${obContents.header.session} does not match expected ${expectedSessionEpoch.value}"
        }
        return joinContents(defContents, obContents, arch)
    }

    internal fun joinContents(
        definitions: AgentDefinitionFile.Contents,
        openBoundary: OpenBoundaryFile.Contents,
        arch: Arch = Arch.current(),
    ): AgentCollection {
        val stacksById: Map<StackTraceId, StackDefinition> = definitions.stacks.associateBy { it.stackTraceId }
        val stackByInvocationId: Map<InvocationId, StackDefinition> =
            definitions.invocations
                .mapNotNull { inv ->
                    val stackId = inv.stackTraceId ?: return@mapNotNull null
                    val stack = stacksById[stackId] ?: return@mapNotNull null
                    inv.invocationId to stack
                }.toMap()

        val events = mutableListOf<AgentEvent>()
        var unmatchedOrFailed = 0L

        for (record in openBoundary.records) {
            val invocationId = record.invocationId
            if (invocationId == null) {
                unmatchedOrFailed++
                continue
            }
            val stack = stackByInvocationId[invocationId]
            if (stack == null || stack.frames.isEmpty()) {
                unmatchedOrFailed++
                continue
            }
            val syscallNumber = resolveSyscallNumber(record.binding, arch)
            if (syscallNumber < 0) {
                unmatchedOrFailed++
                continue
            }
            val args = buildArgs(record)
            val operand = buildOperand(record)
            events +=
                AgentEvent(
                    syscallNumber = syscallNumber,
                    tid = record.tid,
                    args = args,
                    frames =
                        stack.frames.map { frame ->
                            AgentFrame(
                                className = frame.className,
                                methodName = frame.methodName,
                                descriptor = frame.descriptor,
                                bytecodeLocation = frame.bytecodeLocation,
                                kind = frame.kind,
                            )
                        },
                    operand = operand,
                )
        }

        val header = openBoundary.header
        val boundaryLosses =
            header.overflow +
                header.clockFailures +
                header.inputFailures +
                header.identityFailures +
                openBoundary.unpublishedSlots.toLong() +
                unmatchedOrFailed
        val totalAgentLosses = definitions.agentLosses + boundaryLosses
        return AgentCollection(
            resolvedSyscalls = events.size,
            events = events,
            agentLosses = totalAgentLosses,
            kernelLosses = 0L,
        )
    }

    private fun resolveSyscallNumber(
        binding: OpenBoundaryFile.Binding,
        arch: Arch,
    ): Int =
        when (binding) {
            OpenBoundaryFile.Binding.OPEN0 -> {
                val openNum = Syscall.OPEN.numberFor(arch)
                if (openNum >= 0) openNum else Syscall.OPENAT.numberFor(arch)
            }
            OpenBoundaryFile.Binding.OPENAT0 -> Syscall.OPENAT.numberFor(arch)
        }

    private fun buildArgs(record: OpenBoundaryFile.Record): List<Long> =
        when (record.binding) {
            OpenBoundaryFile.Binding.OPEN0 ->
                listOf(
                    0L, // path pointer (diagnostic only; resolved path is in CapturedOperand.Path)
                    record.flags.toLong() and 0xFFFF_FFFFL,
                    record.mode.toLong() and 0xFFFF_FFFFL,
                )
            OpenBoundaryFile.Binding.OPENAT0 ->
                listOf(
                    (record.dirfd?.toLong() ?: AT_FDCWD),
                    0L, // path pointer (diagnostic only; resolved path is in CapturedOperand.Path)
                    record.flags.toLong() and 0xFFFF_FFFFL,
                    record.mode.toLong() and 0xFFFF_FFFFL,
                )
        }

    private fun buildOperand(record: OpenBoundaryFile.Record): CapturedOperand.Path =
        if (record.path != null && !record.failures.input) {
            CapturedOperand.Path(path = record.path, truncated = false, readFailed = false)
        } else {
            CapturedOperand.Path(path = null, truncated = false, readFailed = true)
        }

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
