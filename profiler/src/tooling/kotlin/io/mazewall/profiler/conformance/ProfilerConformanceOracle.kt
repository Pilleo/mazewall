package io.mazewall.profiler.conformance

import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.StackAttribution
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

private const val ORIGIN_COUNTS_PREFIX = "stack_origin_counts="
private const val MATRIX_OUT_PROPERTY = "mazewall.conformance.matrixOut"

private val CARRIER_FRAME_OWNERS =
    setOf(
        "jdk.internal.vm.Continuation",
        "java.util.concurrent.ForkJoinWorkerThread",
        "java.util.concurrent.ForkJoinPool",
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
        "Flavour ${contract.flavourId} expected coverage.complete=$expectedComplete, got ${document.coverage.complete}"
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
            if (originCounts != null) {
                val unknownCount = originCounts["unknown"] ?: 0
                requireInvariant(unknownCount > 0) {
                    "Flavour ${contract.flavourId} expected originCounts['unknown'] > 0, got $originCounts"
                }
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

/** Verifies virtual-thread stack attribution invariants promised by [contract]. */
public fun verifyVirtualThread(
    contract: ProfilerFlavourContract,
    document: ProfileDocument,
    vthreadFile: String,
    originCounts: Map<String, Int>? = null,
) {
    val matchingEntries = stackEntriesForPath(document, vthreadFile)
    when (contract.virtualThreadContract) {
        VirtualThreadContract.NO_CARRIER_LEAK -> {
            val leakedCarrierFrames =
                matchingEntries
                    .flatMap { it.value }
                    .flatMap { it.asList() }
                    .filter { frame -> frame.className in CARRIER_FRAME_OWNERS }
            requireInvariant(leakedCarrierFrames.isEmpty()) {
                "Flavour ${contract.flavourId} leaked carrier-thread frames for '$vthreadFile': $leakedCarrierFrames"
            }
        }
        VirtualThreadContract.TAGGED_UNSUPPORTED_ZERO_CARRIER_LEAK -> {
            requireInvariant(matchingEntries.isEmpty()) {
                "Flavour ${contract.flavourId} must not attach carrier-thread stacks to virtual-thread path " +
                    "'$vthreadFile', found ${matchingEntries.size} entry/entries"
            }
            if (originCounts != null) {
                val unsupportedCount = originCounts["virtual_thread_unsupported"] ?: 0
                requireInvariant(unsupportedCount > 0) {
                    "Flavour ${contract.flavourId} expected originCounts['virtual_thread_unsupported'] > 0, " +
                        "got $originCounts"
                }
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
    when (contract.retransformContract) {
        RetransformContract.GENERATION_INVALIDATED_TORN_POSITIVE -> {
            val tornCount = originCounts?.get("torn_or_unavailable") ?: 0
            requireInvariant(tornCount > 0) {
                "Flavour ${contract.flavourId} expected originCounts['torn_or_unavailable'] > 0 after retransform, " +
                    "got ${originCounts?.toString() ?: "absent"}"
            }
            val staleEntries = stackEntriesForPath(document, afterFile)
            requireInvariant(staleEntries.isEmpty()) {
                "Flavour ${contract.flavourId} must not retain stack entries for post-retransform path '$afterFile', " +
                    "found ${staleEntries.size} entry/entries"
            }
        }
        RetransformContract.NO_AGENT_CACHE,
        RetransformContract.CACHE_INVALIDATED_RESYMBOLIZED,
        -> Unit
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
