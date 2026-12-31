package dev.mazewall.profiler.conformance

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.CollectorSelection
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileCollectorKind
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileIntegrity
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.LinuxOpenFlags
import dev.mazewall.profiler.compiler.ObservedBindKind
import dev.mazewall.profiler.compiler.ObservedExecDetail
import dev.mazewall.profiler.compiler.ObservedOpenDetail
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.compiler.OpenAccessMode
import dev.mazewall.profiler.compiler.SbobObservationEvidence
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Locale

/** Parsed representation of a HotSpot demangled Java frame signature. */
internal data class ParsedJvmFrame(
    val className: String,
    val methodName: String,
    val descriptor: String,
)

/**
 * Pure-Kotlin adapter converting `mw-jvm-enricher` single-shot JSON (`reportDocument`)
 * into a Mazewall [ProfileDocument].
 *
 * Always fails closed if the report attempts to assert `policy_eligibility=true` or
 * `coverage_complete=true`.
 */
public object GoJvmEnricherReportAdapter {
    private val json =
        Json {
            ignoreUnknownKeys = true
            coerceInputValues = true
            explicitNulls = false
        }

    private val OPEN_SYSCALLS = setOf("openat", "openat2")
    private val FS_MUTATION_SYSCALLS =
        setOf(
            "mkdir",
            "mkdirat",
            "unlink",
            "unlinkat",
            "rmdir",
            "rename",
            "renameat",
            "renameat2",
        )
    private val NET_SYSCALLS = setOf("connect", "bind")
    private val EXEC_SYSCALLS = setOf("execve", "execveat")

    public fun fromJson(
        reportJson: String,
        kernelRelease: String = System.getProperty("os.version") ?: "unknown",
    ): ProfileDocument {
        val report = json.decodeFromString<GoReportDocument>(reportJson)
        require(!report.policyEligibility) {
            "Refusing GoJvmEnricher report with policy_eligibility=true; Go eBPF enricher is observational-incomplete"
        }
        require(!report.coverageComplete) {
            "Refusing GoJvmEnricher report with coverage_complete=true; Go eBPF enricher is observational-incomplete"
        }
        return convert(report, kernelRelease)
    }

    private fun convert(
        report: GoReportDocument,
        kernelRelease: String,
    ): ProfileDocument {
        val state = ConversionState()
        for (obs in report.observations) {
            recordObservation(obs, state)
        }
        val behavior = state.toBillOfBehavior()
        val coverage = buildCoverage(report, kernelRelease, behavior)
        return ProfileDocument.from(ProfilingResult(value = Unit, behavior = behavior, coverage = coverage))
    }

    private fun recordObservation(
        obs: GoObservationSummary,
        state: ConversionState,
    ) {
        val syscallLower = obs.syscall.lowercase(Locale.ROOT)
        val syscallUpper = obs.syscall.uppercase(Locale.ROOT)
        Syscall.tryParse(syscallUpper)?.let(state.syscalls::add)

        val (elements, details) = convertFrames(obs.frames)
        val stackKey = buildStackKey(elements, details)
        val event = dispatchObservation(obs, syscallLower, syscallUpper, stackKey, state)
        if (event != null && elements.isNotEmpty()) {
            event.jvmStackTrace = elements
            event.stackFrameDetails = details
            val existing = state.stackProfile.getOrPut(event) { mutableListOf() }
            if (existing.none { it.contentEquals(elements) }) {
                existing.add(elements)
            }
        }
    }

    private fun dispatchObservation(
        obs: GoObservationSummary,
        syscallLower: String,
        syscallUpper: String,
        stackKey: List<String>?,
        state: ConversionState,
    ): TraceEvent? =
        when (syscallLower) {
            in OPEN_SYSCALLS ->
                handleOpenObservation(obs, syscallUpper, stackKey, state.opens, state.fsWritePaths, state.openDetails)
            in FS_MUTATION_SYSCALLS ->
                handleFsMutationObservation(obs, syscallUpper, stackKey, state.fsWritePaths)
            in NET_SYSCALLS ->
                handleNetObservation(obs, syscallUpper, stackKey, state)
            in EXEC_SYSCALLS ->
                handleExecObservation(obs, syscallUpper, stackKey, state.execs, state.execDetails)
            else ->
                TraceEvent.Generic(
                    tid = Tid(obs.pid.toInt()),
                    syscallName = syscallUpper,
                    args = emptyList(),
                    paths = listOfNotNull(obs.path.takeIf { it.isNotBlank() }),
                    stackTrace = stackKey,
                )
        }

    private fun buildStackKey(
        elements: Array<StackTraceElement>,
        details: List<StackFrameDetail>,
    ): List<String>? =
        if (elements.isEmpty()) {
            null
        } else {
            elements.indices.map { idx ->
                val el = elements[idx]
                val desc = details.getOrNull(idx)?.descriptor.orEmpty()
                "${el.className}.${el.methodName}$desc"
            }
        }

    private fun buildCoverage(
        report: GoReportDocument,
        kernelRelease: String,
        behavior: BillOfBehavior,
    ): ProfilingCoverage {
        val droppedEvents =
            (
                report.bpfCounts.reserveFailed +
                    report.bpfCounts.ringbufErrors +
                    report.bpfCounts.enrichmentQueueDropped
            ).coerceAtMost(Int.MAX_VALUE.toULong()).toInt()
        val hasPaths =
            behavior.opens.isNotEmpty() || behavior.fsWritePaths.isNotEmpty() || behavior.execs.isNotEmpty()
        val drainComplete =
            droppedEvents == 0 &&
                report.qualityCounts.definitionTimeout == 0UL &&
                report.qualityCounts.coldUnready == 0UL
        return ProfilingCoverage(
            selection = CollectorSelection(strategy = null, collectorKind = ProfileCollectorKind.EBPF),
            strategyReason = "mw-jvm-enricher observational eBPF capture",
            processWide = true,
            ioUring = IoUringVisibility.UNSEEN,
            pathResolution = if (hasPaths) PathResolutionQuality.RESOLVED else PathResolutionQuality.NONE,
            stacks = StackAttribution.CAPTURED,
            droppedEvents = droppedEvents,
            drainComplete = drainComplete,
            environment = ProfileEnvironment(kernelRelease = kernelRelease, ebpfLoad = EbpfLoad.Available),
            integrity = ProfileIntegrity(complete = false, warnings = buildWarnings(report)),
        )
    }

    private fun buildWarnings(report: GoReportDocument): List<String> =
        buildList {
            add("go_jvm_enricher observational-incomplete capture (policy_eligibility=false)")
            if (report.unpinnedRejections.isNotEmpty()) add("unpinned_rejections=${report.unpinnedRejections.size}")
            if (report.bpfCounts.cooldownSkipped > 0UL) add("cooldown_skipped=${report.bpfCounts.cooldownSkipped}")
            if (report.qualityCounts.coldUnready > 0UL) add("cold_unready=${report.qualityCounts.coldUnready}")
            if (report.qualityCounts.definitionTimeout > 0UL) {
                add("definition_timeout=${report.qualityCounts.definitionTimeout}")
            }
            if (report.qualityCounts.taskMismatch > 0UL) add("task_mismatch=${report.qualityCounts.taskMismatch}")
            if (report.qualityCounts.errorStack > 0UL) add("error_stack=${report.qualityCounts.errorStack}")
        }

    private fun handleOpenObservation(
        obs: GoObservationSummary,
        syscallUpper: String,
        stackTrace: List<String>?,
        opens: MutableSet<String>,
        fsWritePaths: MutableSet<String>,
        openDetails: MutableMap<String, ObservedOpenDetail>,
    ): TraceEvent? {
        val path = obs.path
        if (path.isBlank()) return null
        val flags = obs.openFlags?.toLong()
        val isWrite = flags != null && LinuxOpenFlags.classifyMode(flags, Arch.current()) == OpenAccessMode.WRITE
        opens.add(path)
        if (isWrite) {
            fsWritePaths.add(path)
        }
        val detail =
            ObservedOpenDetail(
                flagMasks = if (flags != null) setOf(flags) else emptySet(),
                hasIncompleteFlags = flags == null,
            )
        openDetails[path] = openDetails[path]?.merge(detail) ?: detail
        val openFlagsEvidence =
            if (flags != null) {
                OpenFlagsEvidence.Complete(flags)
            } else {
                OpenFlagsEvidence.Incomplete(0L, setOf("open_how.flags"))
            }
        return TraceEvent.Open(
            tid = Tid(obs.pid.toInt()),
            syscallName = syscallUpper,
            path = path,
            flags = flags ?: 0L,
            mode = 0,
            stackTrace = stackTrace,
            openFlagsEvidence = openFlagsEvidence,
        )
    }

    private fun handleFsMutationObservation(
        obs: GoObservationSummary,
        syscallUpper: String,
        stackTrace: List<String>?,
        fsWritePaths: MutableSet<String>,
    ): TraceEvent? {
        val paths =
            buildList {
                if (obs.path.isNotBlank()) add(obs.path)
                if (obs.newPath.isNotBlank()) add(obs.newPath)
            }
        if (paths.isEmpty()) return null
        fsWritePaths.addAll(paths)
        return TraceEvent.FsMutation(
            tid = Tid(obs.pid.toInt()),
            syscallName = syscallUpper,
            paths = paths,
            stackTrace = stackTrace,
        )
    }

    private fun handleNetObservation(
        obs: GoObservationSummary,
        syscallUpper: String,
        stackTrace: List<String>?,
        state: ConversionState,
    ): TraceEvent {
        val protoLower = obs.netProto.lowercase(Locale.ROOT)
        val transport = parseTransportProtocol(protoLower)
        val endpoint = buildEndpoint(protoLower, obs.netAddr, obs.netPort)
        val paths = if (protoLower == "unix" && obs.netAddr.isNotBlank()) listOf(obs.netAddr) else emptyList()
        recordNetEvidence(syscallUpper, protoLower, transport, endpoint, state)
        return buildNetTraceEvent(obs, syscallUpper, paths, stackTrace, transport, endpoint)
    }

    private fun parseTransportProtocol(protoLower: String): ObservedTransportProtocol? =
        when (protoLower) {
            "tcp" -> ObservedTransportProtocol.TCP
            "udp" -> ObservedTransportProtocol.UDP
            else -> null
        }

    private fun buildEndpoint(
        protoLower: String,
        netAddr: String,
        netPort: UShort?,
    ): NetworkEndpoint? {
        if (netAddr.isBlank()) return null
        return when (protoLower) {
            "unix" -> NetworkEndpoint(host = "unix:$netAddr", port = null)
            "tcp", "udp" -> NetworkEndpoint(host = netAddr, port = netPort?.toInt())
            else -> null
        }
    }

    private fun recordNetEvidence(
        syscallUpper: String,
        protoLower: String,
        transport: ObservedTransportProtocol?,
        endpoint: NetworkEndpoint?,
        state: ConversionState,
    ) {
        if (endpoint != null && syscallUpper == "CONNECT") {
            state.connects.add(endpoint)
            if (transport != null) {
                state.connectProtocols.getOrPut(endpoint) { linkedSetOf() }.add(transport)
            }
        }
        if (syscallUpper == "BIND") {
            state.bindKinds.add(
                when (protoLower) {
                    "tcp" -> ObservedBindKind.INET_TCP
                    "udp" -> ObservedBindKind.INET_UDP
                    "unix" -> ObservedBindKind.UNIX
                    else -> ObservedBindKind.UNRESOLVED
                },
            )
        }
    }

    private fun buildNetTraceEvent(
        obs: GoObservationSummary,
        syscallUpper: String,
        paths: List<String>,
        stackTrace: List<String>?,
        transport: ObservedTransportProtocol?,
        endpoint: NetworkEndpoint?,
    ): TraceEvent {
        val event =
            TraceEvent.Generic(
                tid = Tid(obs.pid.toInt()),
                syscallName = syscallUpper,
                args = emptyList(),
                paths = paths,
                stackTrace = stackTrace,
            )
        event.transportProtocol = transport
        val resolution =
            if (endpoint != null) {
                ConnectResolution.Resolved(endpoint)
            } else {
                ConnectResolution.Failed(
                    ConnectResolution.Reason.NOT_CAPTURED,
                    "net_proto=${obs.netProto} net_addr=${obs.netAddr}",
                )
            }
        event.attachConnectEvidence(resolution)
        return event
    }

    private fun handleExecObservation(
        obs: GoObservationSummary,
        syscallUpper: String,
        stackTrace: List<String>?,
        execs: MutableSet<String>,
        execDetails: MutableMap<String, ObservedExecDetail>,
    ): TraceEvent? {
        val path = obs.path
        if (path.isBlank()) return null
        execs.add(path)
        val args = obs.execArgs
        val detail =
            if (args.isNotEmpty()) {
                ObservedExecDetail(
                    resolvedArgvs = setOf(args),
                    hasUnresolvedArgv = obs.execArgsTruncated,
                )
            } else {
                ObservedExecDetail(hasUnresolvedArgv = true)
            }
        execDetails[path] = execDetails[path]?.merge(detail) ?: detail
        return TraceEvent.Exec(
            tid = Tid(obs.pid.toInt()),
            syscallName = syscallUpper,
            path = path,
            argv = args.takeIf { it.isNotEmpty() },
            stackTrace = stackTrace,
        )
    }

    private fun convertFrames(frames: List<GoStackFrame>): Pair<Array<StackTraceElement>, List<StackFrameDetail>> {
        val elements = mutableListOf<StackTraceElement>()
        val details = mutableListOf<StackFrameDetail>()
        for (frame in frames) {
            if (frame.frameType != "jvm" && frame.frameType != "hotspot") continue
            val name = frame.functionName.trim()
            if (name.isEmpty()) continue
            val parsed = parseHotSpotSignature(name)
            val fileName = frame.sourceFile.takeIf { it.isNotBlank() }
            val lineNumber = if (frame.sourceLine > 0) frame.sourceLine else -1
            if (parsed != null) {
                elements.add(StackTraceElement(parsed.className, parsed.methodName, fileName, lineNumber))
                details.add(StackFrameDetail(descriptor = parsed.descriptor, bci = frame.bci?.toLong()))
            } else {
                val (cls, method) = splitClassAndMethod(name)
                elements.add(StackTraceElement(cls, method, fileName, lineNumber))
                details.add(StackFrameDetail(descriptor = null, bci = frame.bci?.toLong()))
            }
        }
        return elements.toTypedArray() to details
    }

    /**
     * Parses a HotSpot demangled Java signature such as:
     * `"java.lang.String com.example.Foo.bar(java.nio.file.Path, int)"` or
     * `"void ClusterDemoApp.main(java.lang.String[])"`
     * into class name, method name, and exact JVM method descriptor.
     */
    internal fun parseHotSpotSignature(raw: String): ParsedJvmFrame? {
        val trimmed = raw.trim()
        val openParen = trimmed.indexOf('(')
        val closeParen = trimmed.lastIndexOf(')')
        if (openParen <= 0 || closeParen < openParen || closeParen != trimmed.lastIndex) return null

        val prefix = trimmed.substring(0, openParen).trim()
        val spaceIdx = prefix.lastIndexOf(' ')
        if (spaceIdx <= 0) return null

        val returnTypeRaw = prefix.substring(0, spaceIdx).trim()
        val (className, methodName) = splitClassAndMethod(prefix.substring(spaceIdx + 1).trim())
        val descriptor = buildMethodDescriptor(returnTypeRaw, trimmed.substring(openParen + 1, closeParen).trim())
        return if (className.isEmpty() || methodName.isEmpty() || descriptor == null) {
            null
        } else {
            ParsedJvmFrame(className = className, methodName = methodName, descriptor = descriptor)
        }
    }

    private fun buildMethodDescriptor(
        returnTypeRaw: String,
        paramsPart: String,
    ): String? {
        val returnDesc = toJvmTypeDescriptor(returnTypeRaw) ?: return null
        val paramDescs =
            if (paramsPart.isEmpty()) {
                ""
            } else {
                paramsPart
                    .split(',')
                    .map { rawParam ->
                        val normalized = rawParam.trim()
                        if (normalized == "void") null else toJvmTypeDescriptor(normalized)
                    }.takeIf { list -> list.none { it == null } }
                    ?.joinToString("")
                    ?: return null
            }
        return "($paramDescs)$returnDesc"
    }

    private fun splitClassAndMethod(qualifiedMethod: String): Pair<String, String> {
        val dotIdx = qualifiedMethod.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx == qualifiedMethod.lastIndex) {
            return "" to qualifiedMethod
        }
        return qualifiedMethod.substring(0, dotIdx) to qualifiedMethod.substring(dotIdx + 1)
    }

    internal fun toJvmTypeDescriptor(rawType: String): String? {
        var type = rawType.trim()
        if (type.isEmpty()) return null
        var arrayDims = 0
        if (type.endsWith("...")) {
            arrayDims++
            type = type.removeSuffix("...").trim()
        }
        while (type.endsWith("[]")) {
            arrayDims++
            type = type.removeSuffix("[]").trim()
        }
        val base =
            when (type) {
                "void" -> if (arrayDims == 0) "V" else return null
                "boolean" -> "Z"
                "byte" -> "B"
                "char" -> "C"
                "short" -> "S"
                "int" -> "I"
                "long" -> "J"
                "float" -> "F"
                "double" -> "D"
                else -> "L${type.replace('.', '/')};"
            }
        return "[".repeat(arrayDims) + base
    }

    private class ConversionState {
        val opens = linkedSetOf<String>()
        val fsWritePaths = linkedSetOf<String>()
        val syscalls = linkedSetOf<Syscall>()
        val execs = linkedSetOf<String>()
        val connects = linkedSetOf<NetworkEndpoint>()
        val stackProfile = linkedMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()
        val openDetails = linkedMapOf<String, ObservedOpenDetail>()
        val execDetails = linkedMapOf<String, ObservedExecDetail>()
        val connectProtocols = linkedMapOf<NetworkEndpoint, MutableSet<ObservedTransportProtocol>>()
        val bindKinds = linkedSetOf<ObservedBindKind>()

        fun toBillOfBehavior(): BillOfBehavior =
            BillOfBehavior(
                opens = opens,
                fsWritePaths = fsWritePaths,
                syscalls = syscalls,
                execs = execs,
                connects = connects,
                ioUringOps = emptySet(),
                stackProfile = stackProfile.mapValues { (_, v) -> v.toList() },
                sbobEvidence =
                    SbobObservationEvidence(
                        openDetails = openDetails,
                        execDetails = execDetails,
                        connectProtocols = connectProtocols.mapValues { (_, v) -> v.toSet() },
                        bindKinds = bindKinds,
                    ),
            )
    }

    @Serializable
    private data class GoReportDocument(
        @SerialName("schema_version")
        val schemaVersion: Int = 1,
        @SerialName("policy_eligibility")
        val policyEligibility: Boolean = false,
        @SerialName("coverage_complete")
        val coverageComplete: Boolean = false,
        @SerialName("targets")
        val targets: List<GoTargetSummary> = emptyList(),
        @SerialName("unpinned_rejections")
        val unpinnedRejections: List<GoRejectionRecord> = emptyList(),
        @SerialName("bpf_counts")
        val bpfCounts: GoBpfCounts = GoBpfCounts(),
        @SerialName("quality_counts")
        val qualityCounts: GoQualitySummary = GoQualitySummary(),
        @SerialName("observations")
        val observations: List<GoObservationSummary> = emptyList(),
    )

    @Serializable
    private data class GoTargetSummary(
        val pid: UInt = 0u,
    )

    @Serializable
    private data class GoRejectionRecord(
        val pid: UInt = 0u,
        val reason: String = "",
        val error: String = "",
    )

    @Serializable
    private data class GoBpfCounts(
        @SerialName("reserve_failed")
        val reserveFailed: ULong = 0uL,
        @SerialName("ringbuf_errors")
        val ringbufErrors: ULong = 0uL,
        @SerialName("enrichment_queue_dropped")
        val enrichmentQueueDropped: ULong = 0uL,
        @SerialName("cooldown_skipped")
        val cooldownSkipped: ULong = 0uL,
    )

    @Serializable
    private data class GoQualitySummary(
        val resolved: ULong = 0uL,
        @SerialName("cold_unready")
        val coldUnready: ULong = 0uL,
        @SerialName("definition_timeout")
        val definitionTimeout: ULong = 0uL,
        @SerialName("task_mismatch")
        val taskMismatch: ULong = 0uL,
        @SerialName("error_stack")
        val errorStack: ULong = 0uL,
    )

    @Serializable
    private data class GoObservationSummary(
        val pid: UInt = 0u,
        @SerialName("cgroup_id")
        val cgroupId: ULong = 0uL,
        val syscall: String = "",
        @SerialName("open_flags")
        val openFlags: ULong? = null,
        val path: String = "",
        @SerialName("new_path")
        val newPath: String = "",
        @SerialName("net_proto")
        val netProto: String = "",
        @SerialName("net_addr")
        val netAddr: String = "",
        @SerialName("net_port")
        val netPort: UShort? = null,
        @SerialName("exec_args")
        val execArgs: List<String> = emptyList(),
        @SerialName("exec_args_truncated")
        val execArgsTruncated: Boolean = false,
        val frames: List<GoStackFrame> = emptyList(),
    )

    @Serializable
    private data class GoStackFrame(
        @SerialName("frame_type")
        val frameType: String = "",
        @SerialName("function_name")
        val functionName: String = "",
        @SerialName("source_file")
        val sourceFile: String = "",
        @SerialName("source_line")
        val sourceLine: Int = 0,
        val bci: UInt? = null,
    )
}
