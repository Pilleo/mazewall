package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import dev.mazewall.profiler.jvmtiebpf.attribution.BoundaryEventFile
import dev.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import dev.mazewall.profiler.jvmtiebpf.attribution.OpenBoundaryFile
import dev.mazewall.profiler.jvmtiebpf.attribution.SessionEpoch
import dev.mazewall.profiler.jvmtiebpf.attribution.StackDefinition
import dev.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import dev.mazewall.profiler.jvmtiebpf.attribution.TierECaptureBinding
import dev.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import dev.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit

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
    private const val SOCK_STREAM: Int = 1
    private const val SOCK_DGRAM: Int = 2
    private const val TRUNCATED_ARGV_MARKER: String = "[⋯⋯]"
    private const val DEFAULT_CAPTURE_PROFILE: String = "jdk25-unix-openat0"
    private const val TERMINATE_GRACE_SECONDS: Long = 5L
    internal val DEFAULT_RUN_TIMEOUT: Duration = Duration.ofMinutes(5)

    internal fun defaultCaptureProfile(): TierECaptureProfile = TierECaptureProfile.fromProperty(DEFAULT_CAPTURE_PROFILE)

    private val EXTENDED_BOUNDARY_BINDINGS: Set<TierECaptureBinding> =
        setOf(
            TierECaptureBinding.UNIX_UNLINK0,
            TierECaptureBinding.UNIX_UNLINKAT0,
            TierECaptureBinding.UNIX_MKDIR0,
            TierECaptureBinding.UNIX_RMDIR0,
            TierECaptureBinding.UNIX_RENAME0,
            TierECaptureBinding.UNIX_RENAMEAT0,
            TierECaptureBinding.UNIX_CHMOD0,
            TierECaptureBinding.NET_CONNECT0,
            TierECaptureBinding.NET_BIND0,
            TierECaptureBinding.UNIX_DOMAIN_CONNECT0,
            TierECaptureBinding.UNIX_DOMAIN_BIND0,
            TierECaptureBinding.PROCESS_FORK_AND_EXEC,
        )

    internal fun usesBoundaryEvents(captureProfile: TierECaptureProfile): Boolean =
        captureProfile is TierECaptureProfile.Full ||
            captureProfile.bindings.any { it in EXTENDED_BOUNDARY_BINDINGS }

    internal fun agentPathArgument(
        agentLibrary: Path,
        definitions: Path,
        openBoundary: Path,
        captureProfile: TierECaptureProfile = defaultCaptureProfile(),
        boundaryEvents: Path? = null,
    ): String {
        requireTokenPath(agentLibrary, "agent library")
        requireTokenPath(definitions, "definitions")
        requireTokenPath(openBoundary, "open boundary")
        val sessionHex = SESSION_TAG.toString(SESSION_HEX_RADIX)
        val boundaryPart =
            if (boundaryEvents != null) {
                requireTokenPath(boundaryEvents, "boundary events")
                ",boundary-events=$boundaryEvents"
            } else {
                ""
            }
        val base =
            "-agentpath:$agentLibrary=session=$sessionHex,session-bound-definitions," +
                "definitions=$definitions,open-boundary=$openBoundary$boundaryPart,mode=full-stream"
        val option = captureProfile.agentOption
        return if (option == null) base else "$base,$option"
    }

    internal fun runLive(
        agentLibrary: Path,
        definitions: Path,
        command: List<String>,
        captureProfile: TierECaptureProfile = defaultCaptureProfile(),
        timeout: Duration = DEFAULT_RUN_TIMEOUT,
    ): AgentRunOutcome {
        require(command.isNotEmpty()) { "agent command must be non-empty" }
        require(!timeout.isNegative && !timeout.isZero) { "timeout must be positive: $timeout" }
        require(Files.isRegularFile(agentLibrary)) { "agent library must be an existing file" }
        require(definitions.parent != null && Files.isDirectory(definitions.parent)) { "definitions directory must exist" }
        require(!Files.exists(definitions)) { "definitions file already exists" }
        val openBoundary = definitions.resolveSibling("${definitions.fileName}.mzob")
        require(!Files.exists(openBoundary)) { "open-boundary file already exists" }
        val boundaryEvents =
            if (usesBoundaryEvents(captureProfile)) {
                definitions.resolveSibling("${definitions.fileName}.mzbe").also {
                    require(!Files.exists(it)) { "boundary-events file already exists" }
                }
            } else {
                null
            }
        val argument = agentPathArgument(agentLibrary, definitions, openBoundary, captureProfile, boundaryEvents)
        val argv = listOf(command.first(), argument) + command.drop(1)
        val process = ProcessBuilder(argv).inheritIO().start()
        val exitCode = awaitProcess(process, timeout)
        if (!Files.isRegularFile(definitions)) {
            error("JVMTI-only child exited ($exitCode) without writing definitions file $definitions")
        }
        if (!Files.isRegularFile(openBoundary)) {
            error("JVMTI-only child exited ($exitCode) without writing open-boundary file $openBoundary")
        }
        if (boundaryEvents != null && !Files.isRegularFile(boundaryEvents)) {
            error("JVMTI-only child exited ($exitCode) without writing boundary-events file $boundaryEvents")
        }
        val collection =
            joinArtifacts(
                definitions = definitions,
                openBoundary = openBoundary,
                boundaryEvents = boundaryEvents,
                expectedSessionEpoch = SessionEpoch(SESSION_TAG.toLong()),
                arch = Arch.current(),
            )
        return AgentRunOutcome(exitCode, collection)
    }

    // SUPPRESSION-RATIONALE: Ensures child process is forcibly terminated on any interruption, timeout, or fatal Error before rethrowing.
    @Suppress("TooGenericExceptionCaught")
    internal fun awaitProcess(
        process: Process,
        timeout: Duration,
    ): Int {
        require(!timeout.isNegative && !timeout.isZero) { "timeout must be positive: $timeout" }
        try {
            if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                terminateProcess(process)
                error("JVMTI-only child timed out after $timeout and was forcibly terminated")
            }
            return process.exitValue()
        } catch (interrupted: InterruptedException) {
            terminateProcess(process)
            Thread.currentThread().interrupt()
            throw interrupted
        } catch (failure: Throwable) {
            if (process.isAlive) {
                terminateProcess(process)
            }
            throw failure
        }
    }

    private fun terminateProcess(process: Process) {
        process.destroyForcibly()
        try {
            process.waitFor(TERMINATE_GRACE_SECONDS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /**
     * Joins `MZOB` (and optional `MZBE`) records to `MZSE v2` stack definitions strictly by [InvocationId]
     * (never timestamps). Records whose `invocation_id` is absent, has no stack definition, or has an
     * unrepresentable syscall number for [arch] are counted as losses so they cannot vanish silently.
     */
    internal fun joinArtifacts(
        definitions: Path,
        openBoundary: Path,
        boundaryEvents: Path? = null,
        expectedSessionEpoch: SessionEpoch = SessionEpoch(SESSION_TAG.toLong()),
        arch: Arch = Arch.current(),
    ): AgentCollection {
        val defContents = AgentDefinitionFile.readForSession(definitions, expectedSessionEpoch)
        val obContents = OpenBoundaryFile.read(openBoundary)
        require(obContents.header.session == expectedSessionEpoch.value) {
            "open-boundary session ${obContents.header.session} does not match expected ${expectedSessionEpoch.value}"
        }
        val beContents =
            boundaryEvents?.let { path ->
                BoundaryEventFile.read(path).also { contents ->
                    require(contents.header.session == expectedSessionEpoch.value) {
                        "boundary-events session ${contents.header.session} does not match expected ${expectedSessionEpoch.value}"
                    }
                }
            }
        return joinContents(defContents, obContents, arch, beContents)
    }

    internal fun joinContents(
        definitions: AgentDefinitionFile.Contents,
        openBoundary: OpenBoundaryFile.Contents,
        arch: Arch = Arch.current(),
        boundaryEvents: BoundaryEventFile.Contents? = null,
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

        var boundaryEventLosses = 0L
        if (boundaryEvents != null) {
            for (record in boundaryEvents.records) {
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
                val syscallNumber = resolveBoundarySyscallNumber(record.kind, arch)
                if (syscallNumber < 0) {
                    unmatchedOrFailed++
                    continue
                }
                events +=
                    AgentEvent(
                        syscallNumber = syscallNumber,
                        tid = record.tid,
                        args = buildBoundaryArgs(record),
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
                        operand = buildBoundaryOperand(record),
                        transportProtocol =
                            when (record.kind) {
                                BoundaryEventFile.Kind.NET_CONNECT0,
                                BoundaryEventFile.Kind.NET_BIND0,
                                -> sockTypeToTransportProtocol(record.sockType)
                                BoundaryEventFile.Kind.UNLINK0,
                                BoundaryEventFile.Kind.UNLINKAT0,
                                BoundaryEventFile.Kind.MKDIR0,
                                BoundaryEventFile.Kind.RMDIR0,
                                BoundaryEventFile.Kind.RENAME0,
                                BoundaryEventFile.Kind.RENAMEAT0,
                                BoundaryEventFile.Kind.CHMOD0,
                                BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC,
                                BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0,
                                BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0,
                                -> null
                            },
                        execArgv =
                            if (record.kind == BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC && record.path1 != null && !record.failures.input) {
                                val suffix = if (record.execArgsTruncated) listOf(TRUNCATED_ARGV_MARKER) else emptyList()
                                listOf(record.path1) + record.execArgs + suffix
                            } else {
                                null
                            },
                    )
            }
            val beHeader = boundaryEvents.header
            boundaryEventLosses =
                beHeader.overflow +
                    beHeader.clockFailures +
                    beHeader.inputFailures +
                    beHeader.identityFailures +
                    boundaryEvents.unpublishedSlots.toLong()
        }

        val header = openBoundary.header
        val boundaryLosses =
            header.overflow +
                header.clockFailures +
                header.inputFailures +
                header.identityFailures +
                openBoundary.unpublishedSlots.toLong() +
                boundaryEventLosses +
                unmatchedOrFailed
        val totalAgentLosses = definitions.agentLosses + boundaryLosses
        return AgentCollection(
            resolvedSyscalls = events.size,
            events = events,
            agentLosses = totalAgentLosses,
            kernelLosses = 0L,
        )
    }

    private fun resolveBoundarySyscallNumber(
        kind: BoundaryEventFile.Kind,
        arch: Arch,
    ): Int =
        when (kind) {
            BoundaryEventFile.Kind.UNLINK0 -> fallbackSyscall(Syscall.UNLINK, Syscall.UNLINKAT, arch)
            BoundaryEventFile.Kind.UNLINKAT0 -> Syscall.UNLINKAT.numberFor(arch)
            BoundaryEventFile.Kind.MKDIR0 -> Syscall.MKDIR.numberFor(arch)
            BoundaryEventFile.Kind.RMDIR0 -> Syscall.RMDIR.numberFor(arch)
            BoundaryEventFile.Kind.RENAME0 -> fallbackSyscall(Syscall.RENAME, Syscall.RENAMEAT, arch)
            BoundaryEventFile.Kind.RENAMEAT0 -> Syscall.RENAMEAT.numberFor(arch)
            BoundaryEventFile.Kind.CHMOD0 -> fallbackSyscall(Syscall.CHMOD, Syscall.FCHMODAT, arch)
            BoundaryEventFile.Kind.NET_CONNECT0,
            BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0,
            -> Syscall.CONNECT.numberFor(arch)
            BoundaryEventFile.Kind.NET_BIND0,
            BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0,
            -> Syscall.BIND.numberFor(arch)
            BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC -> Syscall.EXECVE.numberFor(arch)
        }

    private fun fallbackSyscall(
        primary: Syscall,
        fallback: Syscall,
        arch: Arch,
    ): Int {
        val number = primary.numberFor(arch)
        return if (number >= 0) number else fallback.numberFor(arch)
    }

    private fun buildBoundaryArgs(record: BoundaryEventFile.Record): List<Long> =
        when (record.kind) {
            BoundaryEventFile.Kind.UNLINK0,
            BoundaryEventFile.Kind.RMDIR0,
            -> listOf(0L)
            BoundaryEventFile.Kind.UNLINKAT0 -> listOf(record.dirfd1.toLong(), 0L, record.arg1.toLong() and 0xFFFF_FFFFL)
            BoundaryEventFile.Kind.MKDIR0,
            BoundaryEventFile.Kind.CHMOD0,
            -> listOf(0L, record.arg1.toLong() and 0xFFFF_FFFFL)
            BoundaryEventFile.Kind.RENAME0 -> listOf(0L, 0L)
            BoundaryEventFile.Kind.RENAMEAT0 -> listOf(record.dirfd1.toLong(), 0L, record.dirfd2.toLong(), 0L)
            BoundaryEventFile.Kind.NET_CONNECT0,
            BoundaryEventFile.Kind.NET_BIND0,
            -> {
                val len =
                    when (record.addrFamily) {
                        BoundaryEventFile.FAMILY_IPV4 -> 16L
                        BoundaryEventFile.FAMILY_IPV6 -> 28L
                        else -> 0L
                    }
                listOf(0L, 0L, len)
            }
            BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0,
            BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0,
            -> {
                val len =
                    when {
                        record.failures.input -> 0L
                        record.path1.isNullOrEmpty() -> 2L
                        else -> (2 + record.path1.toByteArray(StandardCharsets.UTF_8).size + 1).toLong()
                    }
                listOf(0L, 0L, len)
            }
            BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC -> listOf(0L, 0L, 0L)
        }

    private fun buildBoundaryOperand(record: BoundaryEventFile.Record): CapturedOperand =
        when (record.kind) {
            BoundaryEventFile.Kind.UNLINK0,
            BoundaryEventFile.Kind.UNLINKAT0,
            BoundaryEventFile.Kind.MKDIR0,
            BoundaryEventFile.Kind.RMDIR0,
            BoundaryEventFile.Kind.CHMOD0,
            BoundaryEventFile.Kind.PROCESS_FORK_AND_EXEC,
            -> singlePathOperand(record.path1, record.failures.input)
            BoundaryEventFile.Kind.RENAME0,
            BoundaryEventFile.Kind.RENAMEAT0,
            ->
                CapturedOperand.TwoPaths(
                    first = singlePathOperand(record.path1, record.failures.input),
                    second = singlePathOperand(record.path2, record.failures.input),
                )
            BoundaryEventFile.Kind.NET_CONNECT0,
            BoundaryEventFile.Kind.NET_BIND0,
            BoundaryEventFile.Kind.UNIX_DOMAIN_CONNECT0,
            BoundaryEventFile.Kind.UNIX_DOMAIN_BIND0,
            -> buildSockAddrOperand(record)
        }

    private fun singlePathOperand(
        path: String?,
        inputFailed: Boolean,
    ): CapturedOperand.Path =
        if (path != null && !inputFailed) {
            CapturedOperand.Path(path = path, truncated = false, readFailed = false)
        } else {
            CapturedOperand.Path(path = null, truncated = false, readFailed = true)
        }

    private fun buildSockAddrOperand(record: BoundaryEventFile.Record): CapturedOperand.SockAddr =
        when {
            record.failures.input -> failedSockAddr()
            record.addrFamily == BoundaryEventFile.FAMILY_UNIX -> buildUnixSockAddrOperand(record.path1)
            else -> buildInetSockAddrOperand(record)
        }

    private fun failedSockAddr(): CapturedOperand.SockAddr = CapturedOperand.SockAddr(ByteArray(0), 0, truncated = false, readFailed = true)

    private fun buildUnixSockAddrOperand(path: String?): CapturedOperand.SockAddr =
        if (path.isNullOrEmpty()) {
            val buf = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN)
            buf.putShort(BoundaryEventFile.FAMILY_UNIX.toShort())
            CapturedOperand.SockAddr(buf.array(), 2, truncated = false, readFailed = false)
        } else {
            val pathBytes = path.toByteArray(StandardCharsets.UTF_8)
            val totalLen = 2 + pathBytes.size + 1
            val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.LITTLE_ENDIAN)
            buf.putShort(BoundaryEventFile.FAMILY_UNIX.toShort())
            buf.put(pathBytes)
            buf.put(0)
            CapturedOperand.SockAddr(buf.array(), totalLen, truncated = false, readFailed = false)
        }

    private fun buildInetSockAddrOperand(record: BoundaryEventFile.Record): CapturedOperand.SockAddr {
        val rawAddr = record.addrBytes
        if (rawAddr.isEmpty()) return failedSockAddr()
        val port = record.arg1 and 0xFFFF
        return when (record.addrFamily) {
            BoundaryEventFile.FAMILY_IPV4 -> {
                val buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                buf.putShort(BoundaryEventFile.FAMILY_IPV4.toShort())
                buf.order(ByteOrder.BIG_ENDIAN).putShort(port.toShort())
                buf.put(rawAddr, 0, 4)
                CapturedOperand.SockAddr(buf.array(), 16, truncated = false, readFailed = false)
            }
            BoundaryEventFile.FAMILY_IPV6 -> {
                val buf = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
                buf.putShort(BoundaryEventFile.FAMILY_IPV6.toShort())
                buf.order(ByteOrder.BIG_ENDIAN).putShort(port.toShort())
                buf.putInt(0) // flowinfo
                buf.put(rawAddr, 0, 16)
                buf.putInt(0) // scope_id
                CapturedOperand.SockAddr(buf.array(), 28, truncated = false, readFailed = false)
            }
            else -> failedSockAddr()
        }
    }

    private fun sockTypeToTransportProtocol(sockType: Int): ObservedTransportProtocol? =
        when (sockType) {
            SOCK_STREAM -> ObservedTransportProtocol.TCP
            SOCK_DGRAM -> ObservedTransportProtocol.UDP
            else -> null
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
            OpenBoundaryFile.Binding.OPENAT0,
            OpenBoundaryFile.Binding.FIS_OPEN0,
            OpenBoundaryFile.Binding.FOS_OPEN0,
            OpenBoundaryFile.Binding.RAF_OPEN0,
            -> Syscall.OPENAT.numberFor(arch)
        }

    private fun buildArgs(record: OpenBoundaryFile.Record): List<Long> =
        when (record.binding) {
            OpenBoundaryFile.Binding.OPEN0 ->
                listOf(
                    0L, // path pointer (diagnostic only; resolved path is in CapturedOperand.Path)
                    record.flags.toLong() and 0xFFFF_FFFFL,
                    record.mode.toLong() and 0xFFFF_FFFFL,
                )
            OpenBoundaryFile.Binding.OPENAT0,
            OpenBoundaryFile.Binding.FIS_OPEN0,
            OpenBoundaryFile.Binding.FOS_OPEN0,
            OpenBoundaryFile.Binding.RAF_OPEN0,
            ->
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
