// @ref: docs/architecture/proposal-sbob-spec-interop.md

package dev.mazewall.profiler.compiler

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.api.matchesBehavior
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Metadata
import dev.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import dev.mazewall.sbob.schema.SbobPatternRenderer

/**
 * Projects a measured [BillOfBehavior] (and optional [ProfilingCoverage]) into a
 * learned SBOB v0.4.0 [RuntimeProfileDocument] without fabricating `sbob/managed-by: User`.
 */
internal object RuntimeProfileExporter {
    const val DEFAULT_SUBJECT: String = "host"

    fun export(
        behavior: BillOfBehavior,
        name: String,
        subject: String = DEFAULT_SUBJECT,
        coverage: ProfilingCoverage? = null,
        arch: Arch = Arch.current(),
    ): RuntimeProfileDocument {
        require(name.isNotBlank()) { "RuntimeProfile metadata.name must not be blank" }
        require(subject.isNotBlank()) { "RuntimeProfile subject must not be blank" }

        val evidence = collectCombinedEvidence(behavior)
        var partial = false

        val (opens, openPartial) = buildOpens(behavior, evidence.openDetails, arch)
        if (openPartial) partial = true

        val (execs, execPartial) = buildExecs(behavior.execs, evidence.execDetails)
        if (execPartial) partial = true

        val egress = EgressPeerProjector.buildEgress(behavior.connects, evidence.connectProtocols)
        val syscalls = behavior.syscalls
            .map(Syscall::linuxName)
            .distinct()
            .sorted()

        val coverageComplete = coverage != null && coverage.complete && coverage.matchesBehavior(behavior)
        val status = if (coverageComplete) "completed" else "incomplete"
        val completion = if (coverageComplete && !partial) "complete" else "partial"

        return RuntimeProfileDocument(
            apiVersion = RuntimeProfileDocument.API_VERSION_V1BETA1,
            kind = RuntimeProfileDocument.KIND_RUNTIME_PROFILE,
            subject = subject,
            metadata =
                Metadata(
                    name = name,
                    labels = mapOf(RuntimeProfileDocument.LABEL_SUBJECT_TYPE to subject),
                    annotations =
                        linkedMapOf(
                            RuntimeProfileDocument.ANNOTATION_SPEC_VERSION to RuntimeProfileDocument.SBOB_SPEC_VERSION,
                            RuntimeProfileDocument.ANNOTATION_STATUS to status,
                            RuntimeProfileDocument.ANNOTATION_COMPLETION to completion,
                        ),
                ),
            spec =
                Spec(
                    execs = execs,
                    opens = opens,
                    syscalls = syscalls,
                    egress = egress,
                ),
        )
    }

    private fun collectCombinedEvidence(behavior: BillOfBehavior): SbobObservationEvidence {
        val fromStacksOpen = linkedMapOf<String, ObservedOpenDetail>()
        val fromStacksExec = linkedMapOf<String, ObservedExecDetail>()
        for (event in behavior.stackProfile.keys) {
            if (event is TraceEvent.Open) {
                val flags = (event.openFlagsEvidence as? OpenFlagsEvidence.Complete)?.let { setOf(it.value) }.orEmpty()
                val incomplete = event.openFlagsEvidence is OpenFlagsEvidence.Incomplete
                val procs = event.openerExecutable?.let(::setOf).orEmpty()
                val detail = ObservedOpenDetail(flags, incomplete, procs)
                fromStacksOpen[event.path] = fromStacksOpen[event.path]?.merge(detail) ?: detail
            } else if (event is TraceEvent.Exec) {
                val resolved = (event.execArgvResolution as? ExecArgvResolution.Resolved)?.let { setOf(it.argv) }.orEmpty()
                val detail = ObservedExecDetail(resolved, hasUnresolvedArgv = resolved.isEmpty())
                fromStacksExec[event.path] = fromStacksExec[event.path]?.merge(detail) ?: detail
            }
        }
        val stackEvidence = SbobObservationEvidence(fromStacksOpen, fromStacksExec)
        return (behavior.sbobEvidence + stackEvidence).pruneTo(
            behavior.opens,
            behavior.fsWritePaths,
            behavior.execs,
            behavior.connects,
        )
    }

    private fun buildOpens(
        behavior: BillOfBehavior,
        openDetails: Map<String, ObservedOpenDetail>,
        arch: Arch,
    ): Pair<List<OpenCall>, Boolean> {
        val allPaths = (behavior.opens + behavior.fsWritePaths).toSortedSet()
        var partial = false
        val calls =
            allPaths.map { path ->
                val detail = openDetails[path]
                val flagsResult = resolveOpenFlags(detail, path in behavior.opens, path in behavior.fsWritePaths, arch)
                if (flagsResult.second) partial = true
                OpenCall(
                    path = path,
                    flags = flagsResult.first,
                    processes = detail?.processes.orEmpty().sorted(),
                )
            }
        return calls to partial
    }

    private fun resolveOpenFlags(
        detail: ObservedOpenDetail?,
        inOpens: Boolean,
        inWrites: Boolean,
        arch: Arch,
    ): Pair<List<String>, Boolean> {
        if (detail != null && detail.flagMasks.isNotEmpty()) {
            val symbols = LinkedHashSet<String>()
            var partial = detail.hasIncompleteFlags
            for (mask in detail.flagMasks.sorted()) {
                val decoded = OpenFlagsDecoder.decode(mask, arch)
                symbols.addAll(decoded.symbols)
                if (decoded.hasUnknownBits) partial = true
            }
            if (symbols.isEmpty()) {
                symbols.add(if (inWrites) "O_WRONLY" else "O_RDONLY")
            }
            return symbols.toList() to partial
        }
        val fallback =
            when {
                inOpens && inWrites -> listOf("O_RDWR")
                inWrites -> listOf("O_WRONLY")
                else -> listOf("O_RDONLY")
            }
        return fallback to (detail?.hasIncompleteFlags == true)
    }

    private fun buildExecs(
        execs: Set<String>,
        execDetails: Map<String, ObservedExecDetail>,
    ): Pair<List<ExecCall>, Boolean> {
        var partial = false
        val calls = ArrayList<ExecCall>()
        for (path in execs.sorted()) {
            val detail = execDetails[path]
            val resolved = detail?.resolvedArgvs.orEmpty().sortedWith(ARGV_COMPARATOR)
            for (argv in resolved) {
                calls.add(ExecCall(path = path, args = argv))
            }
            if (resolved.isEmpty() || detail?.hasUnresolvedArgv == true) {
                partial = true
                calls.add(ExecCall(path = path, args = listOf(SbobPatternRenderer.ARGV_WILDCARD)))
            }
        }
        return calls to partial
    }

    private val ARGV_COMPARATOR: Comparator<List<String>> = Comparator { left, right ->
        var cmp = left.size.compareTo(right.size)
        var i = 0
        while (cmp == 0 && i < left.size) {
            cmp = left[i].compareTo(right[i])
            i++
        }
        cmp
    }
}
