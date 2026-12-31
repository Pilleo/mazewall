package dev.mazewall.sbob.runtime

import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Matches HotSpot and SubstrateVM arguments that create or append files on disk. */
internal object JvmFileWriterFlagMatcher {
    private val xlogNonFileOutputs = setOf("", "stdout", "stderr")
    private val xlogSafeBodies = setOf("", "help", "disable", "async", "async:drop", "async:stall")

    /** Checks whether any single JVM argument triggers HotSpot/SubstrateVM disk file creation. */
    fun isFileWriterVmFlag(arg: String): Boolean {
        val trimmed = arg.trim()
        val staticWriter =
            trimmed.startsWith("-XX:AllocateHeapAt=") ||
                trimmed.startsWith("-XX:ErrorFile=") ||
                trimmed == "-XX:+HeapDumpOnOutOfMemoryError" ||
                trimmed == "-XX:+HeapDumpBeforeFullGC" ||
                trimmed == "-XX:+HeapDumpAfterFullGC" ||
                trimmed.startsWith("-XX:HeapDumpPath=") ||
                trimmed == "-XX:+LogVMOutput" ||
                trimmed == "-XX:+LogCompilation" ||
                trimmed.startsWith("-XX:LogFile=") ||
                trimmed == "-XX:+PerfDataSaveToFile" ||
                trimmed == "-XX:+DumpPerfMapAtExit" ||
                trimmed.startsWith("-Xloggc:")
        return staticWriter ||
            isDiskFlightRecorderFlag(trimmed) ||
            isXlogFileTarget(trimmed)
    }

    private fun isDiskFlightRecorderFlag(arg: String): Boolean =
        when {
            arg.startsWith("-XX:StartFlightRecording") -> isStartFlightRecordingToDisk(arg)
            arg.startsWith("-XX:FlightRecorderOptions") ->
                extractJfrOptions(arg, "-XX:FlightRecorderOptions")
                    ?.any { (key, value) -> (key == "repository" || key == "dumppath") && value.isNotEmpty() }
                    ?: false
            else -> false
        }

    private fun isStartFlightRecordingToDisk(arg: String): Boolean {
        val options = extractJfrOptions(arg, "-XX:StartFlightRecording") ?: return true
        val lastDiskValue = options.lastOrNull { (key, _) -> key == "disk" }?.second
        val writesFile =
            options.any { (key, value) ->
                (key == "filename" && value.isNotEmpty()) || (key == "dumponexit" && value != "false")
            }
        return lastDiskValue != "false" || writesFile
    }

    private fun extractJfrOptions(
        arg: String,
        prefix: String,
    ): List<Pair<String, String>>? {
        val rest = arg.removePrefix(prefix)
        if (rest.isEmpty()) {
            return null
        }
        if (rest[0] != '=' && rest[0] != ':') {
            return null
        }
        return rest
            .substring(1)
            .split(',')
            .mapNotNull { token ->
                val eq = token.indexOf('=')
                if (eq <= 0) {
                    null
                } else {
                    val key = token.substring(0, eq).trim().lowercase(Locale.ROOT)
                    val value = token.substring(eq + 1).trim().lowercase(Locale.ROOT)
                    key to value
                }
            }
    }

    private fun isXlogFileTarget(arg: String): Boolean {
        val body = arg.removePrefix("-Xlog:")
        val firstColon = body.indexOf(':')
        return when {
            arg == "-Xlog" || !arg.startsWith("-Xlog:") -> false
            body in xlogSafeBodies -> false
            firstColon < 0 -> false
            else -> {
                val secondColon = body.indexOf(':', firstColon + 1)
                val rawOutput =
                    if (secondColon < 0) body.substring(firstColon + 1) else body.substring(firstColon + 1, secondColon)
                unquoteOutputToken(rawOutput) !in xlogNonFileOutputs
            }
        }
    }

    private fun unquoteOutputToken(raw: String): String {
        val strippedFilePrefix = raw.removePrefix("file=")
        return if (strippedFilePrefix.length >= 2 && strippedFilePrefix.startsWith('"') && strippedFilePrefix.endsWith('"')) {
            strippedFilePrefix.substring(1, strippedFilePrefix.length - 1)
        } else {
            strippedFilePrefix
        }
    }
}
