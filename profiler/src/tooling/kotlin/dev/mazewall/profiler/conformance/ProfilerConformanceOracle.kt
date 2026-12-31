package dev.mazewall.profiler.conformance

import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.Locale

private const val ORIGIN_COUNTS_PREFIX = "stack_origin_counts="
private const val MATRIX_OUT_PROPERTY = "mazewall.conformance.matrixOut"

private val CARRIER_FRAME_OWNERS =
    setOf(
        "java.util.concurrent.ForkJoinWorkerThread",
        "java.util.concurrent.ForkJoinPool",
        "jdk.internal.vm.Continuation",
    )

private val FAIL_CLOSED_OVERLOAD_REASON_KEYWORDS =
    listOf(
        "ambiguous",
        "descriptor",
        "no eligible",
        "no-eligible",
        "noeligible",
        "overload",
        "stripped",
        "debug",
        "fail-closed",
        "fail closed",
    )

/** Scenario file paths shared across differential conformance runs. */
public data class CoreScenarioPaths(
    val allowedFile: String,
    val fisFile: String? = null,
    val fosFile: String? = null,
    val rafFile: String? = null,
    val rawFfmFile: String? = null,
    val vthreadFile: String? = null,
    val missingFile: String? = null,
)

/** Expected observations shared across four-way Java-surface BillOfBehavior parity checks. */
public data class FullBobParityExpectations(
    val readFiles: Set<String>,
    val writeFiles: Set<String>,
    val unixSocketPath: String,
    val execPath: String,
    val execArgs: List<String>,
    val expectExactDescriptors: Boolean = false,
)

/**
 * Verifies four-way Java-surface [dev.mazewall.profiler.api.BillOfBehavior] parity between a
 * [referenceDoc] and a [candidateDoc] produced by [referenceContract] and [candidateContract].
 */
public fun assertFourWayJavaWorkloadParity(
    referenceContract: ProfilerFlavourContract,
    referenceDoc: ProfileDocument,
    candidateContract: ProfilerFlavourContract,
    candidateDoc: ProfileDocument,
    expectations: FullBobParityExpectations,
) {
    val checkRefDescriptors =
        expectations.expectExactDescriptors &&
            referenceContract.stackFidelity == StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
    val checkCandDescriptors =
        expectations.expectExactDescriptors &&
            candidateContract.stackFidelity == StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
    val checkBothFallback = expectations.expectExactDescriptors && !checkRefDescriptors && !checkCandDescriptors

    verifyFullBobParityDocument(
        contract = referenceContract,
        document = referenceDoc,
        expectations = expectations,
        requireExactDescriptors = checkRefDescriptors || checkBothFallback,
    )
    verifyFullBobParityDocument(
        contract = candidateContract,
        document = candidateDoc,
        expectations = expectations,
        requireExactDescriptors = checkCandDescriptors || checkBothFallback,
    )
}

private fun verifyFullBobParityDocument(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    expectations: FullBobParityExpectations,
    requireExactDescriptors: Boolean,
) {
    val behavior = document.behavior
    verifyFullBobParityFiles(contract, behavior, expectations)
    verifyFullBobParityNetwork(contract, behavior, expectations)
    verifyFullBobParityExec(contract, behavior, expectations)
    verifyFullBobParityStacks(contract, behavior, requireExactDescriptors)
}

private fun verifyFullBobParityFiles(
    contract: ProfilerFlavourContract,
    behavior: dev.mazewall.profiler.api.BillOfBehavior,
    expectations: FullBobParityExpectations,
) {
    val stackKeys = behavior.stackProfile.keys
    for (readPath in expectations.readFiles) {
        val observed =
            pathMatchesExact(behavior.opens, readPath) ||
                stackKeys.any { event -> readPath in event.paths }
        requireInvariant(observed) {
            "Flavour ${contract.flavourId} missing read path '$readPath' in opens=${behavior.opens} or stackProfile keys"
        }
    }

    for (writePath in expectations.writeFiles) {
        val exactInWrites = pathMatchesExact(behavior.fsWritePaths, writePath)
        val parentDir = parsePathOrNull(writePath)?.normalize()?.parent?.toString()
        val rolledUpWithEventWitness =
            parentDir != null &&
                parentDir != "/" &&
                pathMatchesExact(behavior.fsWritePaths, parentDir) &&
                stackKeys.any { event -> writePath in event.paths }
        requireInvariant(exactInWrites || rolledUpWithEventWitness) {
            "Flavour ${contract.flavourId} missing write path '$writePath' in fsWritePaths=${behavior.fsWritePaths}"
        }
    }
}

private fun verifyFullBobParityNetwork(
    contract: ProfilerFlavourContract,
    behavior: dev.mazewall.profiler.api.BillOfBehavior,
    expectations: FullBobParityExpectations,
) {
    val stackKeys = behavior.stackProfile.keys
    val observedProtocols =
        buildSet {
            behavior.sbobEvidence.connectProtocols.values
                .forEach(::addAll)
            stackKeys.mapNotNullTo(this) { it.transportProtocol }
        }
    requireInvariant(ObservedTransportProtocol.TCP in observedProtocols) {
        "Flavour ${contract.flavourId} missing TCP transport protocol evidence; observed=$observedProtocols"
    }
    requireInvariant(ObservedTransportProtocol.UDP in observedProtocols) {
        "Flavour ${contract.flavourId} missing UDP transport protocol evidence; observed=$observedProtocols"
    }

    val expectedUnixEndpoint = "unix:${expectations.unixSocketPath}"
    val unixObserved =
        behavior.connects.any { ep -> matchesUnixEndpoint(ep, expectations.unixSocketPath, expectedUnixEndpoint) } ||
            stackKeys.any { event -> isUnixSocketEvent(event, expectations.unixSocketPath, expectedUnixEndpoint) }
    requireInvariant(unixObserved) {
        "Flavour ${contract.flavourId} missing AF_UNIX socket path '${expectations.unixSocketPath}' " +
            "in connects=${behavior.connects} or stackProfile events"
    }
}

private fun matchesUnixEndpoint(
    endpoint: dev.mazewall.profiler.api.NetworkEndpoint,
    unixSocketPath: String,
    expectedUnixEndpoint: String,
): Boolean =
    endpoint.host == unixSocketPath ||
        endpoint.host == expectedUnixEndpoint ||
        endpoint.toString() == unixSocketPath ||
        endpoint.toString() == expectedUnixEndpoint

private fun isUnixSocketEvent(
    event: dev.mazewall.profiler.api.TraceEvent,
    unixSocketPath: String,
    expectedUnixEndpoint: String,
): Boolean {
    val isSocketEvent =
        event.syscallName.equals("CONNECT", ignoreCase = true) ||
            event.syscallName.equals("BIND", ignoreCase = true)
    if (!isSocketEvent) return false
    val resolvedEndpoint = (event.connectResolution as? ConnectResolution.Resolved)?.endpoint
    return (resolvedEndpoint != null && matchesUnixEndpoint(resolvedEndpoint, unixSocketPath, expectedUnixEndpoint)) ||
        unixSocketPath in event.paths
}

private fun verifyFullBobParityExec(
    contract: ProfilerFlavourContract,
    behavior: dev.mazewall.profiler.api.BillOfBehavior,
    expectations: FullBobParityExpectations,
) {
    if (expectations.execPath.isEmpty()) return
    val matchingExecs = matchingExecPaths(behavior.execs, expectations.execPath)
    requireInvariant(matchingExecs.isNotEmpty()) {
        "Flavour ${contract.flavourId} missing exec path '${expectations.execPath}' in execs=${behavior.execs}"
    }
    if (expectations.execArgs.isEmpty()) return
    val observedArgvs =
        matchingExecs.flatMap { execKey ->
            behavior.sbobEvidence.execDetails[execKey]
                ?.resolvedArgvs
                .orEmpty()
        }
    val hasExpectedArgs =
        observedArgvs.any { argv ->
            expectations.execArgs.all { expectedArg -> expectedArg in argv }
        }
    requireInvariant(hasExpectedArgs) {
        "Flavour ${contract.flavourId} missing exec args ${expectations.execArgs} for '${expectations.execPath}'; " +
            "observedArgvs=$observedArgvs"
    }
}

private fun verifyFullBobParityStacks(
    contract: ProfilerFlavourContract,
    behavior: dev.mazewall.profiler.api.BillOfBehavior,
    requireExactDescriptors: Boolean,
) {
    val parityEntries =
        behavior.stackProfile.entries.filter { (_, traces) ->
            traces.any { frames ->
                frames.any { frame ->
                    "${frame.className}.${frame.methodName}".contains("CanonicalCorridorWorkload.runFullBobParity")
                }
            }
        }
    requireInvariant(parityEntries.isNotEmpty()) {
        "Flavour ${contract.flavourId} missing non-empty stack trace containing CanonicalCorridorWorkload.runFullBobParity"
    }
    if (!requireExactDescriptors) return
    val hasExactDescriptor =
        parityEntries.any { (event, traces) ->
            val details = event.stackFrameDetails.orEmpty()
            traces.any { frames ->
                frames.indices.any { idx ->
                    val frame = frames[idx]
                    "${frame.className}.${frame.methodName}" ==
                        "com.example.mazewall.conformance.CanonicalCorridorWorkload.runFullBobParity" &&
                        !details.getOrNull(idx)?.descriptor.isNullOrBlank()
                }
            }
        }
    requireInvariant(hasExactDescriptor) {
        "Flavour ${contract.flavourId} expected non-null JVM method descriptors on " +
            "CanonicalCorridorWorkload.runFullBobParity stack frames"
    }
}

private fun pathMatchesExact(
    candidates: Set<String>,
    target: String,
): Boolean {
    val targetNormalized = parsePathOrNull(target)?.normalize()?.toString() ?: target
    return candidates.any { raw ->
        if (raw == target) return@any true
        val normalized = parsePathOrNull(raw)?.normalize()?.toString()
        normalized != null && normalized == targetNormalized
    }
}

private fun parsePathOrNull(raw: String): Path? =
    try {
        Path.of(raw)
    } catch (_: InvalidPathException) {
        null
    }

private fun matchingExecPaths(
    observedExecs: Set<String>,
    expectedExecPath: String,
): Set<String> {
    val expectedReal = realPathStringOrNull(expectedExecPath)
    return observedExecs.filterTo(linkedSetOf()) { candidate ->
        if (candidate == expectedExecPath) return@filterTo true
        if (expectedReal != null && candidate == expectedReal) return@filterTo true
        val candidateReal = realPathStringOrNull(candidate)
        expectedReal != null && candidateReal == expectedReal
    }
}

private fun realPathStringOrNull(raw: String): String? =
    try {
        Path.of(raw).toRealPath().toString()
    } catch (_: IOException) {
        null
    } catch (_: InvalidPathException) {
        null
    }

/** Single JSONL record describing one conformance scenario outcome for one flavour. */
public data class ConformanceMatrixRecord(
    val scenarioId: String,
    val flavourId: String,
    val verdict: String,
    val planAuthorizationSha256: String? = null,
    val fullPlanSha256: String? = null,
    val evidence: String,
)

/**
 * Appends [record] as a single JSONL line to `-Dmazewall.conformance.matrixOut` if set;
 * otherwise performs a no-op.
 */
public fun appendMatrixRecord(record: ConformanceMatrixRecord) {
    val outputPath = System.getProperty(MATRIX_OUT_PROPERTY)
    if (outputPath.isNullOrBlank()) return
    val target = Path.of(outputPath)
    target.parent?.let(Files::createDirectories)
    val line = formatMatrixRecordJson(record) + "\n"
    Files.writeString(
        target,
        line,
        Charsets.UTF_8,
        StandardOpenOption.CREATE,
        StandardOpenOption.APPEND,
    )
}

/** Parses `stack_origin_counts=k:v,...` diagnostics from coverage warnings. */
public fun parseOriginCounts(warnings: List<String>): Map<String, Int> {
    val line = warnings.firstOrNull { it.startsWith(ORIGIN_COUNTS_PREFIX) } ?: return emptyMap()
    val body = line.removePrefix(ORIGIN_COUNTS_PREFIX)
    if (body.isBlank()) return emptyMap()
    return body.split(',').associate { pair ->
        val parts = pair.split(':', limit = 2)
        requireInvariant(parts.size == 2) { "Malformed stack_origin_counts entry '$pair' in '$line'" }
        val count =
            parts[1].toIntOrNull()
                ?: throw AssertionError("Non-integer stack_origin_counts value in '$pair' from '$line'")
        parts[0] to count
    }
}

/** Verifies coverage completeness and stack-attribution fidelity promised by [contract]. */
public fun verifyCoverage(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
) {
    val expectedComplete =
        when (contract.policyEligibility) {
            PolicyEligibility.KERNEL_COMPLETE,
            PolicyEligibility.KERNEL_COMPLETE_PROCESS_SPEC_ONLY,
            -> true
            PolicyEligibility.OBSERVATIONAL_INCOMPLETE -> false
        }
    requireInvariant(document.coverage.complete == expectedComplete) {
        "Flavour ${contract.flavourId} expected coverage.complete=$expectedComplete, got ${document.coverage.complete} " +
            "(warnings=${document.coverage.warnings}, dropped=${document.coverage.droppedEvents}, drainComplete=${document.coverage.drainComplete})"
    }
    val expectedStacks =
        when (contract.stackFidelity) {
            StackFidelity.SKIPPED -> StackAttribution.SKIPPED
            StackFidelity.JAVA_STACK_TRACE_ONLY,
            StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI,
            -> StackAttribution.CAPTURED
        }
    requireInvariant(document.coverage.stacks == expectedStacks) {
        "Flavour ${contract.flavourId} expected coverage.stacks=$expectedStacks, got ${document.coverage.stacks}"
    }
}

/** Verifies raw FFM open handling promised by [contract]. */
public fun verifyRawFfm(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    rawFfmFile: String,
    originCounts: Map<String, Int>? = null,
) {
    val resolvedCounts = originCounts ?: parseOriginCounts(document.coverage.warnings)
    val opens = document.behavior.opens
    when (contract.rawFfmContract) {
        RawFfmContract.KERNEL_CAPTURED -> {
            requireInvariant(rawFfmFile in opens) {
                "Flavour ${contract.flavourId} expected raw FFM path '$rawFfmFile' in opens=$opens"
            }
        }
        RawFfmContract.KERNEL_CAPTURED_UNKNOWN_ZERO_STALE_STACK -> {
            requireInvariant(rawFfmFile in opens) {
                "Flavour ${contract.flavourId} expected raw FFM path '$rawFfmFile' in opens=$opens"
            }
            val matchingStacks = stackEntriesForPath(document, rawFfmFile)
            requireInvariant(matchingStacks.isEmpty()) {
                "Flavour ${contract.flavourId} must not attach stale stacks to raw FFM path '$rawFfmFile', " +
                    "found ${matchingStacks.size} entry/entries"
            }
            val unknownCount = resolvedCounts["unknown"] ?: 0
            requireInvariant(unknownCount > 0) {
                "Flavour ${contract.flavourId} expected originCounts['unknown'] > 0, got $resolvedCounts"
            }
        }
        RawFfmContract.BLIND_ABSENT -> {
            requireInvariant(rawFfmFile !in opens) {
                "Flavour ${contract.flavourId} must be honestly blind to raw FFM path '$rawFfmFile', " +
                    "but found it in opens"
            }
        }
        RawFfmContract.PROFILE_COMMAND_DROPPED_SESSION_AMBIENT -> {
            requireInvariant(rawFfmFile !in opens) {
                "Flavour ${contract.flavourId} expected raw FFM path '$rawFfmFile' dropped from " +
                    "profileCommand().behavior.opens"
            }
        }
    }
}

/** Verifies legacy `java.io` file I/O visibility promised by [contract]. */
public fun verifyLegacyIo(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    paths: CoreScenarioPaths,
) {
    val checkedPaths = listOfNotNull(paths.fisFile, paths.fosFile, paths.rafFile)
    requireInvariant(checkedPaths.isNotEmpty()) {
        "verifyLegacyIo requires at least one of fisFile, fosFile, or rafFile for flavour ${contract.flavourId}"
    }
    val opens = document.behavior.opens
    val writes = document.behavior.fsWritePaths
    when (contract.legacyIoContract) {
        LegacyIoContract.ALL_KERNEL,
        LegacyIoContract.FIS_FOS_RAF,
        -> verifyLegacyIoPresent(contract, paths, opens, writes)
    }
}

private fun verifyLegacyIoPresent(
    contract: ProfilerFlavourContract,
    paths: CoreScenarioPaths,
    opens: Set<String>,
    writes: Set<String>,
) {
    paths.fisFile?.let { assertPathIn(contract, it, opens, "FIS", "opens") }
    paths.fosFile?.let { fosPath ->
        requireInvariant(fosPath in opens || fosPath in writes) {
            "Flavour ${contract.flavourId} expected FOS path '$fosPath' in opens=$opens or fsWritePaths=$writes"
        }
    }
    paths.rafFile?.let { rafPath ->
        assertPathIn(contract, rafPath, opens, "RAF", "opens")
    }
}

/** Verifies virtual-thread stack attribution invariants promised by [contract]. */
public fun verifyVirtualThread(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    vthreadFile: String,
    originCounts: Map<String, Int>? = null,
) {
    val resolvedCounts = originCounts ?: parseOriginCounts(document.coverage.warnings)
    val matchingEntries = stackEntriesForPath(document, vthreadFile)
    when (contract.virtualThreadContract) {
        VirtualThreadContract.NO_CARRIER_LEAK -> {
            requireInvariant(vthreadFile in document.behavior.opens) {
                "Flavour ${contract.flavourId} expected virtual-thread path '$vthreadFile' in opens=${document.behavior.opens}"
            }
            requireInvariant(matchingEntries.isNotEmpty()) {
                "Flavour ${contract.flavourId} expected non-empty stack entries for virtual-thread path '$vthreadFile'"
            }
            val forbiddenOwners =
                if (contract == ProfilerFlavourContract.JvmtiOnly) {
                    CARRIER_FRAME_OWNERS - "jdk.internal.vm.Continuation"
                } else {
                    CARRIER_FRAME_OWNERS
                }
            val leakedCarrierFrames =
                matchingEntries
                    .flatMap { it.value }
                    .flatMap { it.asList() }
                    .filter { frame -> frame.className in forbiddenOwners }
            requireInvariant(leakedCarrierFrames.isEmpty()) {
                "Flavour ${contract.flavourId} leaked carrier-thread frames for '$vthreadFile': $leakedCarrierFrames"
            }
        }
        VirtualThreadContract.TAGGED_UNSUPPORTED_ZERO_CARRIER_LEAK -> {
            requireInvariant(vthreadFile in document.behavior.opens) {
                "Flavour ${contract.flavourId} expected virtual-thread path '$vthreadFile' in opens=${document.behavior.opens}"
            }
            requireInvariant(matchingEntries.isEmpty()) {
                "Flavour ${contract.flavourId} must not attach carrier-thread stacks to virtual-thread path " +
                    "'$vthreadFile', found ${matchingEntries.size} entry/entries"
            }
            val unsupportedCount = resolvedCounts["virtual_thread_unsupported"] ?: 0
            requireInvariant(unsupportedCount > 0) {
                "Flavour ${contract.flavourId} expected originCounts['virtual_thread_unsupported'] > 0, " +
                    "got $resolvedCounts"
            }
        }
        VirtualThreadContract.CARRIER_FRAMES_VISIBLE_UNFILTERED -> {
            requireInvariant(vthreadFile in document.behavior.opens) {
                "Flavour ${contract.flavourId} expected virtual-thread path '$vthreadFile' in opens=${document.behavior.opens}"
            }
            requireInvariant(matchingEntries.isNotEmpty()) {
                "Flavour ${contract.flavourId} expected non-empty stack entries for virtual-thread path '$vthreadFile'"
            }
        }
    }
}

/** Verifies class-retransformation invalidation invariants promised by [contract]. */
public fun verifyRetransform(
    contract: ProfilerFlavourContract,
    afterFile: String,
    document: ProfileDocument,
    originCounts: Map<String, Int>? = null,
) {
    val resolvedCounts = originCounts ?: parseOriginCounts(document.coverage.warnings)
    when (contract.retransformContract) {
        RetransformContract.GENERATION_INVALIDATED_TORN_POSITIVE -> {
            requireInvariant(afterFile in document.behavior.opens) {
                "Flavour ${contract.flavourId} expected post-retransform path '$afterFile' in opens=${document.behavior.opens}"
            }
            val tornCount = resolvedCounts["torn_or_unavailable"] ?: 0
            requireInvariant(tornCount > 0) {
                "Flavour ${contract.flavourId} expected originCounts['torn_or_unavailable'] > 0 after retransform, " +
                    "got $resolvedCounts"
            }
            val staleEntries = stackEntriesForPath(document, afterFile)
            requireInvariant(staleEntries.isEmpty()) {
                "Flavour ${contract.flavourId} must not retain stack entries for post-retransform path '$afterFile', " +
                    "found ${staleEntries.size} entry/entries"
            }
        }
        RetransformContract.CACHE_INVALIDATED_RESYMBOLIZED -> {
            requireInvariant(afterFile in document.behavior.opens) {
                "Flavour ${contract.flavourId} expected post-retransform path '$afterFile' in opens=${document.behavior.opens}"
            }
            val matchingEntries = stackEntriesForPath(document, afterFile)
            requireInvariant(matchingEntries.isNotEmpty()) {
                "Flavour ${contract.flavourId} expected re-symbolized stack entries for post-retransform path '$afterFile'"
            }
        }
        RetransformContract.NO_AGENT_CACHE -> Unit
    }
}

/** Verifies `-g:none` overload export semantics promised by [contract]. */
public fun verifyOverloadNoDebug(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    exportAttempt: () -> Any?,
) {
    when (contract.overloadNoDebug) {
        OverloadNoDebugContract.NOT_APPLICABLE -> Unit
        OverloadNoDebugContract.FAIL_CLOSED_EXPORT -> {
            requireInvariant(document.behavior.stackProfile.isNotEmpty() || document.behavior.opens.isNotEmpty()) {
                "Flavour ${contract.flavourId} expected recorded behavior before fail-closed overload export check"
            }
            val failure =
                try {
                    exportAttempt()
                    null
                } catch (e: IllegalStateException) {
                    e
                } catch (e: IllegalArgumentException) {
                    e
                }
            if (failure == null) {
                throw AssertionError(
                    "Flavour ${contract.flavourId} must fail closed on -g:none overload export",
                )
            }
            val rawMsg = failure.message.orEmpty()
            val msg = rawMsg.lowercase(Locale.ROOT)
            requireInvariant(FAIL_CLOSED_OVERLOAD_REASON_KEYWORDS.any { it in msg }) {
                "Flavour ${contract.flavourId} failed on -g:none overload export with unexpected message: '$rawMsg'"
            }
        }
        OverloadNoDebugContract.DISAMBIGUATED -> {
            val result = exportAttempt()
            requireInvariant(result != null) {
                "Flavour ${contract.flavourId} expected non-null disambiguated export result for -g:none overload"
            }
        }
    }
}

/** Verifies policy-compilation refusal or success semantics promised by [contract]. */
public fun verifyPolicyRefusal(
    contract: ProfilerFlavourContract,
    attemptToPolicy: () -> Any?,
) {
    when (contract.policyEligibility) {
        PolicyEligibility.OBSERVATIONAL_INCOMPLETE -> {
            try {
                attemptToPolicy()
            } catch (_: IncompleteProfileException) {
                return
            }
            throw AssertionError(
                "Flavour ${contract.flavourId} must throw IncompleteProfileException on toPolicy()",
            )
        }
        PolicyEligibility.KERNEL_COMPLETE -> {
            val result = attemptToPolicy()
            requireInvariant(result != null) {
                "Flavour ${contract.flavourId} expected non-null policy compilation result"
            }
        }
        PolicyEligibility.KERNEL_COMPLETE_PROCESS_SPEC_ONLY -> Unit
    }
}

private fun assertPathIn(
    contract: ProfilerFlavourContract,
    path: String,
    set: Set<String>,
    kind: String,
    field: String,
) {
    requireInvariant(path in set) {
        "Flavour ${contract.flavourId} expected $kind path '$path' in $field=$set"
    }
}

private fun stackEntriesForPath(
    document: ProfileDocument,
    targetPath: String,
) = document.behavior.stackProfile.entries.filter { (event, _) ->
    targetPath in event.paths
}

private fun requireInvariant(
    condition: Boolean,
    message: () -> String,
) {
    if (!condition) {
        throw AssertionError(message())
    }
}

private fun formatMatrixRecordJson(record: ConformanceMatrixRecord): String =
    buildString {
        append('{')
        append("\"scenarioId\":").append(jsonString(record.scenarioId))
        append(",\"flavourId\":").append(jsonString(record.flavourId))
        append(",\"verdict\":").append(jsonString(record.verdict))
        append(",\"planAuthorizationSha256\":").append(record.planAuthorizationSha256?.let(::jsonString) ?: "null")
        append(",\"fullPlanSha256\":").append(record.fullPlanSha256?.let(::jsonString) ?: "null")
        append(",\"evidence\":").append(jsonString(record.evidence))
        append('}')
    }

private fun jsonString(value: String): String =
    buildString(value.length + 2) {
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else ->
                    if (ch < ' ') {
                        append("\\u%04x".format(ch.code))
                    } else {
                        append(ch)
                    }
            }
        }
        append('"')
    }
