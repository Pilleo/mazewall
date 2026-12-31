package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.platform.lifecycle.PathNormalizer
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.compiler.EndpointClassifier
import dev.mazewall.profiler.compiler.ObservedBindKind
import dev.mazewall.profiler.compiler.ObservedExecDetail
import dev.mazewall.profiler.compiler.ObservedOpenDetail
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.compiler.RuntimeProfileExporter
import dev.mazewall.profiler.compiler.SbobObservationEvidence
import dev.mazewall.profiler.internal.BillOfBehaviorDto
import dev.mazewall.profiler.internal.ObservedExecDetailDto
import dev.mazewall.profiler.internal.ObservedOpenDetailDto
import dev.mazewall.profiler.internal.SbobObservationEvidenceDto
import dev.mazewall.profiler.internal.StackFrameDto
import dev.mazewall.profiler.internal.StackProfileEntryDto
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.internal.engine.TraceEventKey
import dev.mazewall.profiler.internal.engine.behavioralKey
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import kotlinx.serialization.json.Json
import java.nio.file.Path

private val jsonSerializer = Json {
    prettyPrint = true
    ignoreUnknownKeys = true
}

/**
 * An immutable record of what kernel-level operations were observed during a
 * profiling run. This is the raw output of the [Profiler] — completely decoupled
 * from any [dev.mazewall.enforcer.api.Policy].
 */
public class BillOfBehavior internal constructor(
    opens: Set<String> = emptySet(),
    fsWritePaths: Set<String> = emptySet(),
    syscalls: Set<Syscall> = emptySet(),
    execs: Set<String> = emptySet(),
    connects: Set<NetworkEndpoint> = emptySet(),
    ioUringOps: Set<String> = emptySet(),
    /**
     * Keyed by [TraceEvent] identity; multiple events for the same syscall name
     * may produce different stack entries if triggered from different call sites.
     */
    stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>,
    internal val sbobEvidence: SbobObservationEvidence = SbobObservationEvidence.EMPTY,
) {
    @JvmOverloads
    public constructor(
        opens: Set<String> = emptySet(),
        fsWritePaths: Set<String> = emptySet(),
        syscalls: Set<Syscall> = emptySet(),
        execs: Set<String> = emptySet(),
        connects: Set<NetworkEndpoint> = emptySet(),
        ioUringOps: Set<String> = emptySet(),
    ) : this(opens, fsWritePaths, syscalls, execs, connects, ioUringOps, emptyMap())

    public val opens: Set<String> = java.util.Set.copyOf(opens)
    public val fsWritePaths: Set<String> = java.util.Set.copyOf(fsWritePaths)
    public val syscalls: Set<Syscall> = java.util.Set.copyOf(syscalls)
    public val execs: Set<String> = java.util.Set.copyOf(execs)
    public val connects: Set<NetworkEndpoint> = java.util.Set.copyOf(connects)
    public val ioUringOps: Set<String> = java.util.Set.copyOf(ioUringOps)
    private val stackProfileStorage = ImmutableStackProfile.copyOf(stackProfile)
    internal val stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>
        get() = stackProfileStorage.snapshot()

    public fun copy(
        opens: Set<String> = this.opens,
        fsWritePaths: Set<String> = this.fsWritePaths,
        syscalls: Set<Syscall> = this.syscalls,
        execs: Set<String> = this.execs,
        connects: Set<NetworkEndpoint> = this.connects,
        ioUringOps: Set<String> = this.ioUringOps,
    ): BillOfBehavior {
        val copiedOpens = java.util.Set.copyOf(opens)
        val copiedWrites = java.util.Set.copyOf(fsWritePaths)
        val copiedExecs = java.util.Set.copyOf(execs)
        val copiedConnects = java.util.Set.copyOf(connects)
        return BillOfBehavior(
            opens = copiedOpens,
            fsWritePaths = copiedWrites,
            syscalls = syscalls,
            execs = copiedExecs,
            connects = copiedConnects,
            ioUringOps = ioUringOps,
            stackProfile = this.stackProfile,
            sbobEvidence = sbobEvidence.pruneTo(copiedOpens, copiedWrites, copiedExecs, copiedConnects),
        )
    }

    internal fun withStackProfile(stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>): BillOfBehavior =
        BillOfBehavior(
            opens = opens,
            fsWritePaths = fsWritePaths,
            syscalls = syscalls,
            execs = execs,
            connects = connects,
            ioUringOps = ioUringOps,
            stackProfile = stackProfile,
            sbobEvidence = sbobEvidence.pruneTo(opens, fsWritePaths, execs, connects),
        )

    override fun equals(other: Any?): Boolean =
        other is BillOfBehavior &&
            opens == other.opens &&
            fsWritePaths == other.fsWritePaths &&
            syscalls == other.syscalls &&
            execs == other.execs &&
            connects == other.connects &&
            ioUringOps == other.ioUringOps &&
        stackProfileStorage == other.stackProfileStorage &&
            sbobEvidence == other.sbobEvidence

    override fun hashCode(): Int =
        (
            listOf(opens, fsWritePaths, syscalls, execs, connects, ioUringOps).hashCode() *
                31 +
                stackProfileStorage.hashCode()
        ) * 31 + sbobEvidence.hashCode()

    /**
     * Compiles this bill of behavior into a [dev.mazewall.enforcer.api.Policy] starting from [base].
     * Defaults HotSpot-safe (`allowMmapExec = true`); pass [denyExecutableMappings] = `true` for
     * GraalVM Native Image / strict W^X. Relative paths in the BoB are resolved against [baseCwd].
     */
    @JvmOverloads
    public fun toPolicy(
        base: Policy<*, Uncompiled> = defaultBasePolicy(),
        baseCwd: Path? = null,
        coverage: ProfilingCoverage? = null,
        denyExecutableMappings: Boolean = false,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = compilePolicy(base, baseCwd, coverage, denyExecutableMappings, allowIncomplete = false)

    /** Test/demo seam. Production compilers must not use this. */
    @JvmSynthetic
    @JvmName("toPolicyAllowingIncomplete")
    internal fun toPolicyAllowingIncomplete(
        base: Policy<*, Uncompiled> = defaultBasePolicy(),
        baseCwd: Path? = null,
        coverage: ProfilingCoverage? = null,
        denyExecutableMappings: Boolean = false,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = compilePolicy(base, baseCwd, coverage, denyExecutableMappings, allowIncomplete = true)

    private fun compilePolicy(
        base: Policy<*, Uncompiled>,
        baseCwd: Path?,
        coverage: ProfilingCoverage?,
        denyExecutableMappings: Boolean,
        allowIncomplete: Boolean,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> {
        val evidence = coverage ?: ProfilingCoverage.absent()
        requireCoverage(evidence, allowIncomplete, target = "toPolicy()", checkCompleteFirst = false)

        val builder = WorkerPolicyBuilder.from(base)
        if (denyExecutableMappings) {
            builder.denyExecutableMappings()
        }
        if (base.defaultAction == dev.mazewall.platform.syscall.SeccompAction.ACT_ALLOW) {
            syscalls.filter { !base.isSyscallAllowed(it) }.forEach { builder.unblock(it) }
        } else {
            syscalls.forEach { builder.allow(it) }
        }
        val pOpens = PathNormalizer.normalizeAndPrune(opens, baseCwd)
        val pWrites = PathNormalizer.normalizeAndPrune(fsWritePaths, baseCwd)
        for (path in pOpens) {
            builder.allowFsRead(
                dev.mazewall.platform.lifecycle.SandboxedPath
            .of(path, allowNonExistent = true),
            )
        }
        for (path in pWrites) {
            builder.allowFsWrite(
                dev.mazewall.platform.lifecycle.SandboxedPath
            .of(path, allowNonExistent = true),
            )
        }
        return builder.build()
    }

    /**
     * Emits a copy-pasteable Kotlin DSL snippet that reproduces the compiled policy.
     * Requires explicit [coverage] (does not default to throwing `ProfilingCoverage.absent()`).
     * Defaults HotSpot-safe (`allowMmapExec = true`); pass [denyExecutableMappings] = `true` for
     * GraalVM Native Image / strict W^X. Relative paths in the BoB are resolved against [baseCwd].
     */
    @JvmOverloads
    public fun toDsl(
        basePolicyName: String = DEFAULT_BASE_POLICY_NAME,
        base: Policy<*, Uncompiled> = defaultBasePolicy(),
        baseCwd: Path? = null,
        coverage: ProfilingCoverage,
        denyExecutableMappings: Boolean = false,
    ): String = compileDsl(basePolicyName, base, baseCwd, coverage, denyExecutableMappings, allowIncomplete = false)

    @JvmSynthetic
    @JvmName("toDslAllowingIncomplete")
    internal fun toDslAllowingIncomplete(
        basePolicyName: String = DEFAULT_BASE_POLICY_NAME,
        base: Policy<*, Uncompiled> = defaultBasePolicy(),
        baseCwd: Path? = null,
        coverage: ProfilingCoverage = ProfilingCoverage.absent(),
        denyExecutableMappings: Boolean = false,
    ): String = compileDsl(basePolicyName, base, baseCwd, coverage, denyExecutableMappings, allowIncomplete = true)

    private fun compileDsl(
        basePolicyName: String,
        base: Policy<*, Uncompiled>,
        baseCwd: Path?,
        coverage: ProfilingCoverage,
        denyExecutableMappings: Boolean,
        allowIncomplete: Boolean,
    ): String {
        requireCoverage(coverage, allowIncomplete, target = "toDsl()", checkCompleteFirst = true)

        val sb = StringBuilder()
        val pOpens = PathNormalizer.normalizeAndPrune(opens, baseCwd)
        val pWrites = PathNormalizer.normalizeAndPrune(fsWritePaths, baseCwd)
        sb.append("val policy = WorkerPolicyBuilder.from($basePolicyName)\n")
        if (denyExecutableMappings || !base.allowMmapExec) {
            sb.append("    .denyExecutableMappings()\n")
        }

        val (methodName, list) =
            if (base.defaultAction == dev.mazewall.platform.syscall.SeccompAction.ACT_ALLOW) {
                ".unblock" to syscalls.filter { !base.isSyscallAllowed(it) }.sortedBy { it.name }
            } else {
                ".allow" to syscalls.sortedBy { it.name }
            }

        if (list.isNotEmpty()) {
            sb.append("    $methodName(\n")
            sb.append(list.joinToString(",\n") { "        Syscall.${it.name}" })
            sb.append("\n    )\n")
        }
        for (path in pOpens.sorted()) sb.append("    .allowFsRead(${kotlinStringLiteral(path)})\n")
        for (path in pWrites.sorted()) sb.append("    .allowFsWrite(${kotlinStringLiteral(path)})\n")

        // Emit warning comment if incomplete coverage is allowed
        if (allowIncomplete && (execs.isNotEmpty() || connects.isNotEmpty())) {
            sb.append("    // WARNING: destinations not enforced - ")
            val warnings = mutableListOf<String>()
            if (execs.isNotEmpty()) warnings.add("exec")
            if (connects.isNotEmpty()) warnings.add("connect")
            sb.append(warnings.joinToString(", "))
            sb.append(" destinations were observed but cannot be enforced\n")
        }

        sb.append("    .build()")
        return sb.toString()
    }

    private fun requireCoverage(
        evidence: ProfilingCoverage,
        allowIncomplete: Boolean,
        target: String,
        checkCompleteFirst: Boolean,
    ) {
        if (checkCompleteFirst) {
            requireComplete(this, evidence, allowIncomplete)
        }
        rejectIf(
            connects.isNotEmpty(),
            evidence,
            allowIncomplete,
            "connect destinations were observed but cannot be enforced; $target only unblocks SOCKET/CONNECT",
        )
        rejectIf(
            execs.isNotEmpty(),
            evidence,
            allowIncomplete,
            "exec destinations were observed but cannot be enforced; $target only unblocks EXECVE",
        )
        val unenforceable = unenforceableIoUringOps()
        rejectIf(
            unenforceable.isNotEmpty(),
            evidence,
            allowIncomplete,
            "io_uring opcodes were observed that cannot be enforced by Landlock: ${unenforceable.joinToString(",")}",
        )
        if (!checkCompleteFirst) {
            requireComplete(this, evidence, allowIncomplete)
        }
    }

    private fun rejectIf(
        condition: Boolean,
        evidence: ProfilingCoverage,
        allowIncomplete: Boolean,
        message: String,
    ) {
        if (condition && !allowIncomplete) {
            throw IncompleteProfileException(
                evidence.withWarnings(
                    complete = false,
                    warnings = evidence.warnings + message,
                ),
            )
        }
    }

    private fun unenforceableIoUringOps(): List<String> = ioUringOps.filter { op -> FsEffect.ofUring(UringOp.parse(op), emptyList()) is FsEffect.Unenforceable }

    /**
     * Merges two bills of behavior (union of all observations).
     */
    public operator fun plus(other: BillOfBehavior): BillOfBehavior {
        val mergedStackProfile = linkedMapOf<TraceEventKey, Pair<TraceEvent, MutableList<Array<StackTraceElement>>>>()

        fun merge(profile: Map<TraceEvent, List<Array<StackTraceElement>>>) {
            for ((event, traces) in profile) {
                val entry = mergedStackProfile.getOrPut(event.behavioralKey()) { event to mutableListOf() }
                for (trace in traces) {
                    if (entry.second.none { it.contentEquals(trace) }) entry.second += trace
                }
            }
        }
        merge(stackProfile)
        merge(other.stackProfile)

        val mergedEvidence = sbobEvidence + other.sbobEvidence
        val hasUntypedBind =
            (Syscall.BIND in syscalls && sbobEvidence.bindKinds.isEmpty()) ||
                (Syscall.BIND in other.syscalls && other.sbobEvidence.bindKinds.isEmpty())
        val finalEvidence =
            if (hasUntypedBind) {
                mergedEvidence.copy(bindKinds = mergedEvidence.bindKinds + ObservedBindKind.UNRESOLVED)
            } else {
                mergedEvidence
            }
        return BillOfBehavior(
            opens = opens + other.opens,
            fsWritePaths = fsWritePaths + other.fsWritePaths,
            syscalls = syscalls + other.syscalls,
            execs = execs + other.execs,
            connects = connects + other.connects,
            ioUringOps = ioUringOps + other.ioUringOps,
            stackProfile = mergedStackProfile.values.associate { (event, traces) -> event to traces },
            sbobEvidence = finalEvidence,
        )
    }

    /**
     * Returns a new [BillOfBehavior] where paths matching the given [BaselinePathProfile]
     * are excluded from [opens], [fsWritePaths], and [execs].
     */
    public fun filterPaths(profile: BaselinePathProfile): BillOfBehavior =
        BillOfBehavior(
            opens = opens.filterNot { profile.matches(it) }.toSet(),
            fsWritePaths = fsWritePaths.filterNot { profile.matches(it) }.toSet(),
            syscalls = syscalls,
            execs = execs.filterNot { profile.matches(it) }.toSet(),
            connects = connects,
            ioUringOps = ioUringOps,
            stackProfile = stackProfile.filterKeys { event ->
                event.paths.none { profile.matches(it) }
            },
            sbobEvidence = sbobEvidence.filterPaths(profile),
        )

    /**
     * Exports this learned [BillOfBehavior] into a standard SBOB v0.4.0 [RuntimeProfileDocument]
     * (never stamping `sbob/managed-by: User`).
     */
    @JvmOverloads
    public fun toRuntimeProfile(
        name: String,
        subject: String = RuntimeProfileExporter.DEFAULT_SUBJECT,
        coverage: ProfilingCoverage? = null,
    ): RuntimeProfileDocument = RuntimeProfileExporter.export(this, name, subject, coverage)

    /**
     * Serializes this learned [BillOfBehavior] into deterministic SBOB v0.4.0 YAML.
     */
    @JvmOverloads
    public fun toRuntimeProfileYaml(
        name: String,
        subject: String = RuntimeProfileExporter.DEFAULT_SUBJECT,
        coverage: ProfilingCoverage? = null,
    ): String = RuntimeProfileCodec.toYaml(toRuntimeProfile(name, subject, coverage))

    /**
     * Serializes this Bill of Behavior into the internal profiler-envelope JSON payload
     * used by [ProfileDocument]. External SBOB exports use [toRuntimeProfileYaml].
     */
    @JvmSynthetic
    internal fun encodeBehaviorJson(): String = jsonSerializer.encodeToString<BillOfBehaviorDto>(toDto())

    @JvmSynthetic
    internal fun toDto(): BillOfBehaviorDto {
        val prunedOpens = PathNormalizer.normalizeAndPrune(opens, null).sorted().toSet()
        val prunedWrites = PathNormalizer.normalizeAndPrune(fsWritePaths, null).sorted().toSet()
        val sortedSyscalls = syscalls.sortedBy { it.name }.map { it.name }.toSet()
        val sortedExecs = execs.sorted().toSet()

        val rekeyedEvidence = rekeyOpenEvidence(sbobEvidence, prunedOpens, prunedWrites)
        val prunedEvidence = rekeyedEvidence.pruneTo(prunedOpens, prunedWrites, sortedExecs, connects)
        return BillOfBehaviorDto(
            opens = prunedOpens,
            fsWritePaths = prunedWrites,
            syscalls = sortedSyscalls,
            execs = sortedExecs,
            connects = connects.map { it.toString() }.sorted().toSet(),
            ioUringOps = ioUringOps.sorted().toSet(),
            stackProfile = stackProfileDtos(includeOpenFlagsEvidence = true),
            sbobEvidence = encodeSbobEvidence(prunedEvidence),
        )
    }

    /**
     * Serializes only the stackTrace data into a beautifully formatted JSON array.
     */
    public fun toStackTracesJson(): String =
        jsonSerializer.encodeToString<List<StackProfileEntryDto>>(
            stackProfileDtos(includeOpenFlagsEvidence = false),
        )

    private fun rekeyOpenEvidence(
        evidence: SbobObservationEvidence,
        prunedOpens: Set<String>,
        prunedWrites: Set<String>,
    ): SbobObservationEvidence {
        if (evidence.openDetails.isEmpty()) return evidence
        val allPruned = prunedOpens + prunedWrites
        val prunedPaths = allPruned.map { it to Path.of(it) }
        val rekeyed = LinkedHashMap<String, ObservedOpenDetail>()
        for ((rawPath, detail) in evidence.openDetails) {
            if (rawPath !in opens && rawPath !in fsWritePaths) continue
            val normalized = PathNormalizer.normalizeAndPrune(setOf(rawPath), null).singleOrNull() ?: rawPath
            val targetKey = resolvePrunedAncestorKey(normalized, allPruned, prunedPaths) ?: continue
            rekeyed[targetKey] = rekeyed[targetKey]?.merge(detail) ?: detail
        }
        return evidence.copy(openDetails = rekeyed)
    }

    private fun resolvePrunedAncestorKey(
        normalized: String,
        allPruned: Set<String>,
        prunedPaths: List<Pair<String, Path>>,
    ): String? {
        if (normalized in allPruned) return normalized
        val normalizedPath = Path.of(normalized)
        return prunedPaths
            .filter { (_, candidate) -> normalizedPath.startsWith(candidate) }
            .maxByOrNull { (_, candidate) -> candidate.nameCount }
            ?.first
    }

    private fun encodeSbobEvidence(evidence: SbobObservationEvidence): SbobObservationEvidenceDto? {
        if (evidence.openDetails.isEmpty() && evidence.execDetails.isEmpty() && evidence.connectProtocols.isEmpty() && evidence.bindKinds.isEmpty()) {
            return null
        }
        val openDetails =
            evidence.openDetails.entries
                .sortedBy { it.key }
                .associate { (path, detail) ->
                    path to
                        ObservedOpenDetailDto(
                            flagMasks = detail.flagMasks.sorted().toSet(),
                            hasIncompleteFlags = detail.hasIncompleteFlags,
                            processes = detail.processes.sorted().toSet(),
                        )
                }
        val execDetails =
            evidence.execDetails.entries
                .sortedBy { it.key }
                .associate { (path, detail) ->
                    path to
                        ObservedExecDetailDto(
                            resolvedArgvs = detail.resolvedArgvs.sortedWith(STRING_LIST_COMPARATOR).toSet(),
                            hasUnresolvedArgv = detail.hasUnresolvedArgv,
                        )
                }
        val connectProtocols =
            evidence.connectProtocols.entries
                .sortedBy { it.key.toString() }
                .associate { (endpoint, protocols) ->
                    endpoint.toString() to protocols.map(ObservedTransportProtocol::name).sorted().toSet()
                }
        val bindKinds =
            evidence.bindKinds
                .map(ObservedBindKind::name)
                .sorted()
                .toSet()
        return SbobObservationEvidenceDto(openDetails, execDetails, connectProtocols, bindKinds)
    }

    private fun formatBindEndpoint(resolvedEndpoint: NetworkEndpoint?): String? {
        if (resolvedEndpoint == null) return null
        return when (EndpointClassifier.classify(resolvedEndpoint)) {
            is dev.mazewall.profiler.compiler.ClassifiedEndpoint.Inet,
            is dev.mazewall.profiler.compiler.ClassifiedEndpoint.UnixPath,
            -> resolvedEndpoint.toString()
            is dev.mazewall.profiler.compiler.ClassifiedEndpoint.UnixAbstract,
            is dev.mazewall.profiler.compiler.ClassifiedEndpoint.Netlink,
            -> null
        }
    }

    private fun genericOpenFlags(
        event: TraceEvent,
        includeOpenFlagsEvidence: Boolean,
        openEvidence: OpenFlagsEvidence?,
    ): Long? {
        if (!includeOpenFlagsEvidence || openEvidence != null || event !is TraceEvent.Generic) return null
        return when (event.syscallName.uppercase(java.util.Locale.ROOT)) {
            "OPEN" -> event.args.getOrNull(1)
            "OPENAT" -> event.args.getOrNull(2)
            else -> null
        }
    }

    private fun toStackFrameDtos(
        frames: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
    ): List<StackFrameDto> {
        val aligned = details?.takeIf { it.size == frames.size }
        return frames.mapIndexed { index, frame ->
            val detail = aligned?.get(index)
            StackFrameDto(
                classLoader = frame.classLoaderName,
                module = frame.moduleName,
                moduleVersion = frame.moduleVersion,
                className = frame.className,
                methodName = frame.methodName,
                fileName = frame.fileName,
                lineNumber = frame.lineNumber,
                descriptor = detail?.descriptor,
                bci = detail?.bci,
            )
        }
    }

    private fun stackProfileDtos(includeOpenFlagsEvidence: Boolean): List<StackProfileEntryDto> =
        stackProfile.entries
            .flatMap { (event, tracesList) ->
                val openEvidence = if (includeOpenFlagsEvidence) (event as? TraceEvent.Open)?.openFlagsEvidence else null
                val flagValue = openEvidence?.value ?: genericOpenFlags(event, includeOpenFlagsEvidence, openEvidence)
                val unknownFlags =
                    when (openEvidence) {
                        is OpenFlagsEvidence.Incomplete -> openEvidence.unknownSymbols.toSortedSet()
                        is OpenFlagsEvidence.Complete, null -> emptySet()
                    }
                val resolvedEndpoint = (event.connectResolution as? ConnectResolution.Resolved)?.endpoint
                val isBind = event.syscallName.equals("BIND", ignoreCase = true)
                val bindEndpointStr = if (isBind) formatBindEndpoint(resolvedEndpoint) else null
                val connectEndpointStr = if (isBind) null else resolvedEndpoint?.toString()
                val args = if (event is TraceEvent.Generic) event.args else emptyList()
                tracesList.map { frames ->
                    StackProfileEntryDto(
                        syscall = event.syscallName,
                        paths = event.paths,
                        args = args,
                        openFlagsEvidenceValue = flagValue,
                        openFlagsUnknownSymbols = unknownFlags,
                        connectEndpoint = connectEndpointStr,
                        bindEndpoint = bindEndpointStr,
                        transportProtocol = event.transportProtocol?.name,
                        stackTrace = toStackFrameDtos(frames, event.stackFrameDetails),
                    )
                }
            }.sortedWith(STACK_PROFILE_ENTRY_COMPARATOR)

    public companion object {
        internal const val DEFAULT_BASE_POLICY_NAME: String = "ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()"

        internal fun defaultBasePolicy(): Policy<PolicyScope.ProcessWideSafe, Uncompiled> =
            ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()

        private val STRING_LIST_COMPARATOR: Comparator<List<String>> =
            Comparator { left, right ->
                val limit = minOf(left.size, right.size)
                for (i in 0 until limit) {
                    val cmp = left[i].compareTo(right[i])
                    if (cmp != 0) return@Comparator cmp
                }
                left.size.compareTo(right.size)
            }

        private val STACK_PROFILE_ENTRY_COMPARATOR: Comparator<StackProfileEntryDto> =
            compareBy<StackProfileEntryDto>(
                { it.syscall },
                { it.paths.joinToString("\u0000") },
                { it.args.joinToString(",") },
                { it.openFlagsEvidenceValue ?: Long.MIN_VALUE },
                { it.openFlagsUnknownSymbols.joinToString(",") },
                { it.connectEndpoint.orEmpty() },
                { it.bindEndpoint.orEmpty() },
                { it.transportProtocol.orEmpty() },
                { it.stackTrace.toString() },
            )

        @JvmSynthetic
        internal fun withEvidence(
            opens: Set<String> = emptySet(),
            fsWritePaths: Set<String> = emptySet(),
            syscalls: Set<Syscall> = emptySet(),
            execs: Set<String> = emptySet(),
            connects: Set<NetworkEndpoint> = emptySet(),
            ioUringOps: Set<String> = emptySet(),
            stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = emptyMap(),
            sbobEvidence: SbobObservationEvidence = SbobObservationEvidence.EMPTY,
        ): BillOfBehavior = BillOfBehavior(opens, fsWritePaths, syscalls, execs, connects, ioUringOps, stackProfile, sbobEvidence)

        /**
         * Monoid identity for formal composition (issue-018): an empty SBoB that leaves any
         * other profile unchanged under [plus].
         */
        @JvmField
        public val EMPTY: BillOfBehavior = BillOfBehavior()

        @JvmStatic
        public fun empty(): BillOfBehavior = EMPTY

        private fun parseEndpoint(raw: String): NetworkEndpoint =
            if (EndpointClassifier.isLocalHost(raw)) {
                NetworkEndpoint(raw, null)
            } else {
                parseBracketedEndpoint(raw) ?: parseHostPortEndpoint(raw) ?: NetworkEndpoint(raw, null)
            }

        private fun parseBracketedEndpoint(raw: String): NetworkEndpoint? {
            if (!raw.startsWith("[")) return null
            val close = raw.indexOf(']')
            if (close <= 1) return null
            val host = raw.substring(1, close)
            val rest = raw.substring(close + 1)
            val port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() else null
            return NetworkEndpoint(host, port)
        }

        private fun parseHostPortEndpoint(raw: String): NetworkEndpoint? {
            if (raw.count { it == ':' } != 1) return null
            val split = raw.lastIndexOf(':')
            val port = raw.substring(split + 1).toIntOrNull() ?: return null
            return NetworkEndpoint(raw.substring(0, split), port)
        }

        @JvmSynthetic
        internal fun decodeJson(
            json: String,
            requireKnownSyscalls: Boolean,
        ): BillOfBehavior = fromDto(jsonSerializer.decodeFromString<BillOfBehaviorDto>(json), requireKnownSyscalls)

        @JvmSynthetic
        internal fun fromDto(
            dto: BillOfBehaviorDto,
            requireKnownSyscalls: Boolean,
        ): BillOfBehavior {
            val mappedSyscalls =
                dto.syscalls
                    .mapNotNull { name ->
                        val syscall = Syscall.tryParse(name)
                        require(!requireKnownSyscalls || syscall != null) { "Unknown syscall in complete profile document: $name" }
                        syscall
                    }.toSet()

            val stackProfile = mutableMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()
            for (entry in dto.stackProfile) {
                val event = decodeStackEvent(entry)
                if (entry.stackTrace.any { it.descriptor != null || it.bci != null }) {
                    event.stackFrameDetails = entry.stackTrace.map { StackFrameDetail(it.descriptor, it.bci) }
                }
                val frames =
                    entry.stackTrace
                        .map { frameDto ->
                            StackTraceElement(
                                frameDto.classLoader,
                                frameDto.module,
                                frameDto.moduleVersion,
                                frameDto.className,
                                frameDto.methodName,
                                frameDto.fileName,
                                frameDto.lineNumber,
                            )
                        }.toTypedArray()
                stackProfile.getOrPut(event) { mutableListOf() }.add(frames)
            }

            return withEvidence(
                opens = dto.opens,
                fsWritePaths = dto.fsWritePaths,
                syscalls = mappedSyscalls,
                execs = dto.execs,
                connects = dto.connects.map { parseEndpoint(it) }.toSet(),
                ioUringOps = dto.ioUringOps,
                stackProfile = stackProfile,
                sbobEvidence = decodeSbobEvidence(dto.sbobEvidence),
            )
        }

        private fun decodeSbobEvidence(dto: SbobObservationEvidenceDto?): SbobObservationEvidence {
            if (dto == null) return SbobObservationEvidence.EMPTY
            val openDetails =
                dto.openDetails.mapValues { (_, detail) ->
                    ObservedOpenDetail(
                        flagMasks = detail.flagMasks,
                        hasIncompleteFlags = detail.hasIncompleteFlags,
                        processes = detail.processes,
                    )
                }
            val execDetails =
                dto.execDetails.mapValues { (_, detail) ->
                    ObservedExecDetail(
                        resolvedArgvs = detail.resolvedArgvs,
                        hasUnresolvedArgv = detail.hasUnresolvedArgv,
                    )
                }
            val connectProtocols =
                dto.connectProtocols.entries.associate { (rawEndpoint, rawProtocols) ->
                    val protocols =
                        rawProtocols
                            .map { raw ->
                                requireNotNull(ObservedTransportProtocol.entries.firstOrNull { it.name == raw }) {
                                    "Unknown observed transport protocol: $raw"
                                }
                            }.toSet()
                    parseEndpoint(rawEndpoint) to protocols
                }
            val bindKinds =
                dto.bindKinds
                    .map { raw ->
                        requireNotNull(ObservedBindKind.entries.firstOrNull { it.name == raw }) {
                            "Unknown observed bind kind: $raw"
                        }
                    }.toSet()
            return SbobObservationEvidence(openDetails, execDetails, connectProtocols, bindKinds)
        }

        private fun decodeStackEvent(entry: StackProfileEntryDto): TraceEvent {
            val stackKeys =
                if (entry.stackTrace.any { it.descriptor != null || it.bci != null }) {
                    entry.stackTrace.map { "${it.className}.${it.methodName}${it.descriptor.orEmpty()}@${it.bci ?: -1}" }
                } else {
                    null
                }
            val legacy = TraceEvent(
                tidValue = 0,
                syscallName = entry.syscall,
                args = entry.args.toLongArray(),
                paths = entry.paths,
                stackTrace = stackKeys,
            )
            val evidenceValue = entry.openFlagsEvidenceValue
            if (legacy is TraceEvent.Open && evidenceValue != null) {
                return TraceEvent.Open(
                    tid = legacy.tid,
                    syscallName = legacy.syscallName,
                    path = legacy.path,
                    flags = evidenceValue,
                    mode = legacy.mode,
                    stackTrace = stackKeys,
                    openFlagsEvidence = if (entry.openFlagsUnknownSymbols.isEmpty()) {
                        OpenFlagsEvidence.Complete(evidenceValue)
                    } else {
                        OpenFlagsEvidence.Incomplete(evidenceValue, entry.openFlagsUnknownSymbols)
                    },
                )
            }
            val endpoint = entry.connectEndpoint?.takeIf { it.isNotBlank() } ?: entry.bindEndpoint?.takeIf { it.isNotBlank() }
            if (legacy is TraceEvent.Generic && endpoint != null) {
                legacy.attachConnectEvidence(ConnectResolution.Resolved(parseEndpoint(endpoint)))
            }
            if (!entry.transportProtocol.isNullOrBlank()) {
                legacy.transportProtocol = ObservedTransportProtocol.entries.firstOrNull { it.name == entry.transportProtocol }
            }
            return legacy
        }
    }
}

private fun requireComplete(
    behavior: BillOfBehavior,
    coverage: ProfilingCoverage,
    allowIncomplete: Boolean,
) {
    when (coverage.evidence()) {
        is ProfileEvidence.Complete -> {
            if (!allowIncomplete && !coverage.matchesBehavior(behavior)) {
                throw IncompleteProfileException(coverage.invalidateForBehaviorMismatch())
            }
        }
        is ProfileEvidence.Incomplete -> {
            if (!allowIncomplete) {
                throw IncompleteProfileException(coverage)
            }
        }
    }
}
