package dev.mazewall.sbob.runtime

import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

/** Single native library load attempt captured during staging `kernelMode=observe` execution. */
public data class ObservedNativeLibrary(
    public val target: String,
    public val sha256: String?,
    public val steadyState: Boolean,
    public val reason: String,
)

/**
 * Thread-safe, bounded, deduplicated recorder used strictly in opt-in staging
 * `kernelMode=observe` runs to capture all missing classes, dynamic proxy tuples,
 * hidden-class violations, and denied native-library loads in a single soak pass.
 */
public class SbobObservationRecorder(
    private val maxEntriesPerCategory: Int = DEFAULT_MAX_ENTRIES,
) {
    init {
        require(maxEntriesPerCategory >= 0) { "maxEntriesPerCategory must be non-negative: $maxEntriesPerCategory" }
    }

    private data class Snapshot(
        val missingClasses: List<String>,
        val missingProxyTuples: List<List<String>>,
        val unauthorizedHiddenClasses: List<String>,
        val otherBytecodeViolations: List<String>,
        val deniedNativeLibraries: List<ObservedNativeLibrary>,
    )

    private val lock = Any()
    private val missingClasses = TreeSet<String>()
    private val missingProxyTuples = TreeSet<String>()
    private val unauthorizedHiddenClasses = TreeSet<String>()
    private val otherBytecodeViolations = TreeSet<String>()
    private val deniedNativeLibraries = TreeMap<String, ObservedNativeLibrary>()

    /** Records an unallowlisted class loaded by a launched application classloader. */
    public fun recordMissingClass(internalName: String) {
        synchronized(lock) {
            if (missingClasses.size < maxEntriesPerCategory) {
                missingClasses.add(internalName)
            }
        }
    }

    /** Records an unallowlisted JDK dynamic proxy interface tuple. */
    public fun recordMissingProxyTuple(interfaces: List<String>) {
        val normalized = interfaces.map { it.replace('.', '/') }.sorted().joinToString(",")
        synchronized(lock) {
            if (missingProxyTuples.size < maxEntriesPerCategory) {
                missingProxyTuples.add(normalized)
            }
        }
    }

    /** Records an unauthorized JEP 371 hidden class definition attempt. */
    public fun recordUnauthorizedHiddenClass(
        caller: String?,
        host: String?,
        reason: String,
    ) {
        val entry = "caller=${caller ?: "none"} host=${host ?: "none"} reason=$reason"
        synchronized(lock) {
            if (unauthorizedHiddenClasses.size < maxEntriesPerCategory) {
                unauthorizedHiddenClasses.add(entry)
            }
        }
    }

    /** Records any other bytecode-guard violation (redefinition, loader mismatch, re-entrancy). */
    public fun recordBytecodeViolation(reason: String) {
        synchronized(lock) {
            if (otherBytecodeViolations.size < maxEntriesPerCategory) {
                otherBytecodeViolations.add(reason)
            }
        }
    }

    /** Records a native library load that would be denied under `kernelMode=enforce`. */
    public fun recordDeniedNativeLibrary(
        target: String,
        sha256: String?,
        steadyState: Boolean,
        reason: String,
    ) {
        val key = "$target|${sha256.orEmpty()}|$steadyState"
        synchronized(lock) {
            if (deniedNativeLibraries.size < maxEntriesPerCategory || key in deniedNativeLibraries) {
                deniedNativeLibraries.putIfAbsent(
                    key,
                    ObservedNativeLibrary(
                        target = target,
                        sha256 = sha256,
                        steadyState = steadyState,
                        reason = reason,
                    ),
                )
            }
        }
    }

    public fun missingClasses(): List<String> = synchronized(lock) { missingClasses.toList() }

    public fun missingProxyTuples(): List<List<String>> =
        synchronized(lock) {
            missingProxyTuples.map { raw -> if (raw.isEmpty()) emptyList() else raw.split(',') }
        }

    public fun unauthorizedHiddenClasses(): List<String> = synchronized(lock) { unauthorizedHiddenClasses.toList() }

    public fun otherBytecodeViolations(): List<String> = synchronized(lock) { otherBytecodeViolations.toList() }

    public fun deniedNativeLibraries(): List<ObservedNativeLibrary> = synchronized(lock) { deniedNativeLibraries.values.toList() }

    public fun totalFindings(): Int =
        synchronized(lock) {
            missingClasses.size +
                missingProxyTuples.size +
                unauthorizedHiddenClasses.size +
                otherBytecodeViolations.size +
                deniedNativeLibraries.size
        }

    public fun isEmpty(): Boolean = totalFindings() == 0

    private fun takeSnapshot(): Snapshot =
        synchronized(lock) {
            Snapshot(
                missingClasses = missingClasses.toList(),
                missingProxyTuples = missingProxyTuples.map { raw -> if (raw.isEmpty()) emptyList() else raw.split(',') },
                unauthorizedHiddenClasses = unauthorizedHiddenClasses.toList(),
                otherBytecodeViolations = otherBytecodeViolations.toList(),
                deniedNativeLibraries = deniedNativeLibraries.values.toList(),
            )
        }

    /** Formats a concise human-readable staging summary. */
    public fun toTextSummary(): String {
        val snap = takeSnapshot()
        val classes = snap.missingClasses
        val proxies = snap.missingProxyTuples
        val hidden = snap.unauthorizedHiddenClasses
        val other = snap.otherBytecodeViolations
        val natives = snap.deniedNativeLibraries
        return buildString {
            appendLine("SBoB Observe-Mode Report (STAGING ONLY - enforcement disabled)")
            appendLine("  missingClasses (${classes.size}): ${if (classes.isEmpty()) "(none)" else classes.joinToString(", ")}")
            appendLine("  missingProxyTuples (${proxies.size}): ${if (proxies.isEmpty()) "(none)" else proxies.joinToString("; ") { it.joinToString(",") }}")
            appendLine("  unauthorizedHiddenClasses (${hidden.size}): ${if (hidden.isEmpty()) "(none)" else hidden.joinToString("; ")}")
            appendLine("  otherBytecodeViolations (${other.size}): ${if (other.isEmpty()) "(none)" else other.joinToString("; ")}")
            appendLine(
                "  deniedNativeLibraries (${natives.size}): " +
                    if (natives.isEmpty()) {
                        "(none)"
                    } else {
                        natives.joinToString("; ") { "${it.target} (steadyState=${it.steadyState}, sha256=${it.sha256 ?: "unknown"})" }
                    },
            )
        }
    }

    /** Formats a deterministic JSON report including `suggestedReachabilityMetadata`. */
    public fun toReportJson(): String {
        val snap = takeSnapshot()
        val classes = snap.missingClasses
        val proxies = snap.missingProxyTuples
        val hidden = snap.unauthorizedHiddenClasses
        val other = snap.otherBytecodeViolations
        val natives = snap.deniedNativeLibraries
        return buildString {
            appendLine("{")
            appendLine("  \"mode\": \"observe\",")
            appendLine("  \"missingClasses\": ${jsonStringArray(classes)},")
            appendLine("  \"missingProxyTuples\": ${jsonNestedStringArray(proxies)},")
            appendLine("  \"unauthorizedHiddenClasses\": ${jsonStringArray(hidden)},")
            appendLine("  \"otherBytecodeViolations\": ${jsonStringArray(other)},")
            appendLine("  \"deniedNativeLibraries\": ${jsonNativeArray(natives)},")
            appendLine("  \"suggestedReachabilityMetadata\": {")
            appendLine("    \"reflection\": ${jsonReflectionArray(classes)},")
            appendLine("    \"proxies\": ${jsonProxyGuidanceArray(proxies)},")
            appendLine("    \"jni\": []")
            appendLine("  }")
            appendLine("}")
        }
    }

    private fun jsonStringArray(values: List<String>): String {
        if (values.isEmpty()) return "[]"
        return values.joinToString(prefix = "[", postfix = "]", separator = ", ") { jsonString(it) }
    }

    private fun jsonNestedStringArray(values: List<List<String>>): String {
        if (values.isEmpty()) return "[]"
        return values.joinToString(prefix = "[", postfix = "]", separator = ", ") { jsonStringArray(it) }
    }

    private fun jsonNativeArray(values: List<ObservedNativeLibrary>): String {
        if (values.isEmpty()) return "[]"
        return values.joinToString(prefix = "[\n", postfix = "\n  ]", separator = ",\n") { item ->
            val shaPart = item.sha256?.let { jsonString(it) } ?: "null"
            "    {\"target\": ${jsonString(item.target)}, \"sha256\": $shaPart, \"steadyState\": ${item.steadyState}, \"reason\": ${jsonString(item.reason)}}"
        }
    }

    private fun jsonReflectionArray(internalNames: List<String>): String {
        if (internalNames.isEmpty()) return "[]"
        return internalNames.joinToString(prefix = "[\n", postfix = "\n    ]", separator = ",\n") { internalName ->
            "      {\"type\": ${jsonString(internalName.replace('/', '.'))}}"
        }
    }

    private fun jsonProxyGuidanceArray(tuples: List<List<String>>): String {
        if (tuples.isEmpty()) return "[]"
        return tuples.joinToString(prefix = "[\n", postfix = "\n    ]", separator = ",\n") { tuple ->
            val fqns = tuple.map { it.replace('/', '.') }
            "      {\"interfaces\": ${jsonStringArray(fqns)}}"
        }
    }

    private fun jsonString(value: String): String =
        buildString {
            append('"')
            for (ch in value) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else ->
                        if (ch.code < FIRST_PRINTABLE_ASCII) {
                            append("\\u").append(ch.code.toString(HEX_RADIX).padStart(UNICODE_ESCAPE_LEN, '0'))
                        } else {
                            append(ch)
                        }
                }
            }
            append('"')
        }

    public companion object {
        public const val DEFAULT_MAX_ENTRIES: Int = 2048
        private const val FIRST_PRINTABLE_ASCII = 0x20
        private const val HEX_RADIX = 16
        private const val UNICODE_ESCAPE_LEN = 4
    }
}
