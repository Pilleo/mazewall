package dev.mazewall.profiler.api

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.HexFormat

internal const val BEHAVIOR_MISMATCH_WARNING: String =
    "measured coverage does not match the supplied BillOfBehavior"

internal fun BillOfBehavior.evidenceDigest(): String {
    val digest = MessageDigest.getInstance("SHA-256")
    digest.appendSection("opens", opens.sorted())
    digest.appendSection("fsWritePaths", fsWritePaths.sorted())
    digest.appendSection("syscalls", syscalls.map { it.name }.sorted())
    digest.appendSection("execs", execs.sorted())
    digest.appendSection("connects", connects.map { it.toString() }.sorted())
    digest.appendSection("ioUringOps", ioUringOps.sorted())
    return HexFormat.of().formatHex(digest.digest())
}

internal fun ProfilingCoverage.boundTo(behavior: BillOfBehavior): ProfilingCoverage = copy(integrity = integrity.copy(boundBehaviorDigest = behavior.evidenceDigest()))

internal fun ProfilingCoverage.matchesBehavior(behavior: BillOfBehavior): Boolean {
    val bound = integrity.boundBehaviorDigest
    return bound == null || bound == behavior.evidenceDigest()
}

internal fun ProfilingCoverage.invalidateForBehaviorMismatch(): ProfilingCoverage =
    withWarnings(
        warnings = (warnings + BEHAVIOR_MISMATCH_WARNING).distinct(),
        complete = false,
    )

private fun MessageDigest.appendSection(
    label: String,
    entries: List<String>,
) {
    appendLengthPrefixed(label)
    appendLengthPrefixed(entries.size.toString())
    for (entry in entries) {
        appendLengthPrefixed(entry)
    }
}

private fun MessageDigest.appendLengthPrefixed(value: String) {
    val bytes = value.toByteArray(StandardCharsets.UTF_8)
    val header = "${bytes.size}:".toByteArray(StandardCharsets.UTF_8)
    update(header)
    update(bytes)
    update('\n'.code.toByte())
}
