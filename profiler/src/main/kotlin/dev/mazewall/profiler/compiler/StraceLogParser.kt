package dev.mazewall.profiler.compiler

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.PathResolutionFailure
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.combinePathResolution
import dev.mazewall.profiler.internal.ProfilerSyscallCatalog

/** Converts completed `strace -f` records into immutable observations. */
internal object StraceLogParser {
    private const val HEX_RADIX = 16

    class StraceParseResult(
        observations: List<ProfileObservation>,
        val droppedRecords: Int,
    ) {
        val observations: List<ProfileObservation> = java.util.List.copyOf(observations)
    }

    fun parseWithStats(log: String): StraceParseResult = parseLines(log.lineSequence())

    fun parseLines(lines: Sequence<String>): StraceParseResult {
        val observations = mutableListOf<ProfileObservation>()
        var dropped = 0
        for (line in lines) {
            val cleaned = line.trim()
            if (cleaned.isEmpty() || cleaned.startsWith("+++") || cleaned.startsWith("---")) continue
            if (cleaned.contains("<unfinished") || cleaned.contains("resumed>")) {
                dropped++
                continue
            }
            val observation = parseLine(cleaned)
            if (observation != null) {
                observations += observation
            } else if (cleaned.contains('(') || cleaned.contains(')')) {
                dropped++
            }
        }
        return StraceParseResult(java.util.List.copyOf(observations), dropped)
    }

    fun parse(log: String): List<ProfileObservation> = parseWithStats(log).observations

    fun parseLine(line: String): ProfileObservation? {
        val call = parseCall(line) ?: return null
        if (call.name == "CONNECT") {
            StraceArgumentTokenizer.parseConnect(call.arguments)?.let {
                return ProfileObservation.Connect(call.correlation, ObservationSource.STRACE, it)
            }
        }
        val pathEvidence = parsePaths(call.name, call.operands)
        val flagsEvidence = parseFlags(call.name, call.operands)
        val observation = ProfileObservation.Syscall(
            correlation = call.correlation,
            source = ObservationSource.STRACE,
            name = call.name,
            paths = pathEvidence.paths,
            openFlags = (flagsEvidence as? OpenFlagsEvidence.Complete)?.value,
            openFlagsEvidence = flagsEvidence,
        )
        val withPaths = observation.withPathResolution(combinePathResolution(pathEvidence.paths, pathEvidence.failures))
        return if (call.name == "BIND") withPaths.withBindKind(parseBindKind(call.arguments)) else withPaths
    }

    private val saFamilyPattern = Regex("""\bsa_family=([A-Z0-9_]+)""")

    private fun parseBindKind(arguments: String): ObservedBindKind =
        when (saFamilyPattern.find(arguments)?.groupValues?.get(1)) {
            "AF_NETLINK" -> ObservedBindKind.NETLINK
            "AF_UNIX", "AF_LOCAL" -> ObservedBindKind.UNIX
            "AF_INET6", "AF_INET" -> ObservedBindKind.INET_OTHER
            else -> ObservedBindKind.UNRESOLVED
        }

    // Guards reject incomplete open-ended strace records before operands can become evidence.
    private fun parseCall(line: String): ParsedCall? {
        val cleaned = line.trim().takeUnless {
            it.isEmpty() || it.startsWith("+++") || it.startsWith("---") || it.contains("<unfinished") || it.contains("resumed>")
        } ?: return null
        val header = parseCallHeader(cleaned) ?: return null
        val arguments = StraceArgumentTokenizer.completedArguments(cleaned, header.openParen)
        return arguments?.let {
            ParsedCall(header.name, it, tokenizeArguments(it), ObservationCorrelation(tgid = header.pid, tid = Tid(header.pid)))
        }
    }

    private fun parseCallHeader(cleaned: String): ParsedCallHeader? {
        val openParen = cleaned.indexOf('(')
        val beforeParen = cleaned.takeIf { openParen > 0 }?.substring(0, openParen)?.trim() ?: return null
        val prefix = beforeParen.split(Regex("\\s+"))
        val name = prefix.lastOrNull()?.uppercase(java.util.Locale.ROOT)?.takeIf(String::isNotEmpty) ?: return null
        return ParsedCallHeader(name, prefix.firstOrNull()?.toIntOrNull() ?: 0, openParen)
    }

    private fun parsePaths(
        syscallName: String,
        operands: List<String>,
    ): ParsedPaths {
        val pathFailures = mutableListOf<PathResolutionFailure>()
        val paths = buildList {
            ProfilerSyscallCatalog.stracePathOperandIndices(syscallName).forEachIndexed { pathIndex, operandIndex ->
                when (val decoded = operands.getOrNull(operandIndex)?.let(StraceQuotedStringDecoder::decodeQuoted)) {
                    is StraceQuotedStringDecoder.DecodedPath.Complete -> add(decoded.value)

                    is StraceQuotedStringDecoder.DecodedPath.Incomplete -> {
                        pathFailures += PathResolutionFailure(
                            operandIndex = pathIndex,
                            reason = PathResolutionFailure.Reason.Truncated,
                            detail = decoded.detail,
                        )
                    }

                    null -> {
                        pathFailures += PathResolutionFailure(
                            operandIndex = pathIndex,
                            reason = PathResolutionFailure.Reason.Missing,
                            detail = "strace did not report a quoted pathname for $syscallName operand $pathIndex",
                        )
                    }
                }
            }
        }
        return ParsedPaths(paths, pathFailures)
    }

    private fun parseFlags(
        syscallName: String,
        operands: List<String>,
    ): OpenFlagsEvidence? =
        when (syscallName) {
            "OPEN" -> operands.getOrNull(1)?.let(::parseOpenFlags)
            "OPENAT" -> operands.getOrNull(2)?.let(::parseOpenFlags)
            "OPENAT2" -> operands.getOrNull(2)?.let(::parseOpenHowFlags) ?: missingOpenHowFlags()
            else -> null
        }

    internal fun tokenizeArguments(arguments: String): List<String> = StraceArgumentTokenizer.tokenizeArguments(arguments)

    private fun parseOpenHowFlags(structure: String): OpenFlagsEvidence {
        val body = structure.trim().removePrefix("{").removeSuffix("}")
        val flags = tokenizeArguments(body)
            .firstOrNull { it.substringBefore('=').trim() == "flags" }
            ?.substringAfter('=', "")
            ?.trim()
        return flags?.takeIf(String::isNotEmpty)?.let(::parseOpenFlags) ?: missingOpenHowFlags()
    }

    private fun missingOpenHowFlags(): OpenFlagsEvidence = OpenFlagsEvidence.Incomplete(0, setOf("open_how.flags"))

    private fun parseOpenFlags(raw: String): OpenFlagsEvidence {
        var value = 0L
        val unknown = linkedSetOf<String>()
        raw.split('|').map(String::trim).filter(String::isNotEmpty).forEach { token ->
            val parsed = LinuxOpenFlags.flagValue(token) ?: token.parseInteger()
            if (parsed == null) unknown += token else value = value or parsed
        }
        return if (unknown.isEmpty()) OpenFlagsEvidence.Complete(value) else OpenFlagsEvidence.Incomplete(value, unknown)
    }

    private fun String.parseInteger(): Long? =
        when {
            startsWith("0x", ignoreCase = true) -> drop(2).toLongOrNull(HEX_RADIX)
            matches(Regex("[0-9]+")) -> toLongOrNull()
            else -> null
        }

    private data class ParsedCall(
        val name: String,
        val arguments: String,
        val operands: List<String>,
        val correlation: ObservationCorrelation,
    )

    private data class ParsedCallHeader(
        val name: String,
        val pid: Int,
        val openParen: Int,
    )

    private data class ParsedPaths(
        val paths: List<String>,
        val failures: List<PathResolutionFailure>,
    )
}
