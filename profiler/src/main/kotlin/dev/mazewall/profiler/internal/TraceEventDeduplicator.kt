package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.LinuxOpenFlags
import dev.mazewall.profiler.compiler.OpenAccessMode
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.util.logging.Logger

private const val DEDUPLICATION_WINDOW_MS = 500L
private const val FNV1A_64_OFFSET_BASIS = -0x340d631b7bdddcdbL
private const val FNV1A_64_PRIME = 0x100000001b3L
private const val HEX_RADIX = 16
private const val BYTE_MASK = 0xff
private const val NULL_STRING_MARKER = 0xffL
private const val SHIFT_BYTE_1 = 8
private const val SHIFT_BYTE_2 = 16
private const val SHIFT_BYTE_3 = 24

internal fun shouldDeduplicateTraceEvent(
    event: TraceEvent,
    pathCache: MutableMap<String, Long>,
    maxDedupEntries: Int,
    logger: Logger,
    now: Long = System.currentTimeMillis(),
): Boolean {
    val cacheKey = buildDeduplicationKey(event) ?: return false
    return synchronized(pathCache) {
        val lastSeen = pathCache[cacheKey]
        if (lastSeen != null && now - lastSeen < DEDUPLICATION_WINDOW_MS) {
            logger.fine("Deduplicated profiler event")
            true
        } else {
            if (lastSeen == null && pathCache.size >= maxDedupEntries) {
                evictDedupEntriesLocked(pathCache, maxDedupEntries, now)
            }
            pathCache[cacheKey] = now
            false
        }
    }
}

private fun buildDeduplicationKey(event: TraceEvent): String? {
    val resolution = event.pathResolution as? PathResolution.Resolved
    val modePrefix = if (event is TraceEvent.Open) openModeKey(event) else ""
    val argvPrefix = if (event is TraceEvent.Exec) execArgvKey(event) else ""
    val invalid =
        resolution == null ||
            event.connectResolution is ConnectResolution.Failed ||
            modePrefix == null ||
            argvPrefix == null
    if (invalid) return null
    return buildString {
        append("resolved:")
        append(modePrefix)
        append(openerKey(event))
        append(argvPrefix)
        append(event.syscallName.length)
        append(':')
        append(event.syscallName)
        for (path in resolution.paths) {
            append(':')
            append(path.length)
            append(':')
            append(path)
        }
        val stack = event.jvmStackTrace
        if (stack != null) {
            appendStackFingerprint(this, stack)
        }
    }
}

private fun appendStackFingerprint(
    builder: StringBuilder,
    stack: Array<StackTraceElement>,
) {
    var hash = FNV1A_64_OFFSET_BASIS
    for (frame in stack) {
        hash = fnv1aString(hash, frame.className)
        hash = fnv1aString(hash, frame.methodName)
        hash = fnv1aString(hash, frame.fileName)
        hash = fnv1aInt(hash, frame.lineNumber)
    }
    builder.append(":stack:")
    builder.append(stack.size)
    builder.append(':')
    builder.append(java.lang.Long.toUnsignedString(hash, HEX_RADIX))
    val top = stack.firstOrNull()
    if (top != null) {
        builder.append(':')
        builder.append(top.className.length)
        builder.append(':')
        builder.append(top.className)
        builder.append(':')
        builder.append(top.methodName.length)
        builder.append(':')
        builder.append(top.methodName)
    }
}

private fun fnv1aString(
    initial: Long,
    value: String?,
): Long {
    var hash = initial
    if (value == null) {
        return (hash xor NULL_STRING_MARKER) * FNV1A_64_PRIME
    }
    hash = fnv1aInt(hash, value.length)
    for (i in 0 until value.length) {
        val ch = value[i].code
        hash = (hash xor (ch and BYTE_MASK).toLong()) * FNV1A_64_PRIME
        hash = (hash xor ((ch ushr SHIFT_BYTE_1) and BYTE_MASK).toLong()) * FNV1A_64_PRIME
    }
    return hash
}

private fun fnv1aInt(
    initial: Long,
    value: Int,
): Long {
    var hash = initial
    hash = (hash xor (value and BYTE_MASK).toLong()) * FNV1A_64_PRIME
    hash = (hash xor ((value ushr SHIFT_BYTE_1) and BYTE_MASK).toLong()) * FNV1A_64_PRIME
    hash = (hash xor ((value ushr SHIFT_BYTE_2) and BYTE_MASK).toLong()) * FNV1A_64_PRIME
    hash = (hash xor ((value ushr SHIFT_BYTE_3) and BYTE_MASK).toLong()) * FNV1A_64_PRIME
    return hash
}

private fun openModeKey(event: TraceEvent.Open): String? =
    when (val flags = event.openFlagsEvidence) {
        is OpenFlagsEvidence.Complete -> "${classifyOpenMode(flags.value)}:${flags.value}:"
        is OpenFlagsEvidence.Incomplete -> null
    }

private fun execArgvKey(event: TraceEvent.Exec): String? =
    when (val argv = event.execArgvResolution) {
        is ExecArgvResolution.Resolved ->
            buildString {
                append("argv:")
                append(argv.argv.size)
                append(':')
                for (arg in argv.argv) {
                    append(arg.length)
                    append(':')
                    append(arg)
                    append(':')
                }
            }

        is ExecArgvResolution.Failed -> null
        ExecArgvResolution.NotApplicable -> ""
    }

private fun openerKey(event: TraceEvent): String {
    val exe = (event as? TraceEvent.Open)?.openerExecutable ?: return ""
    return "exe:${exe.length}:$exe:"
}

private fun evictDedupEntriesLocked(
    pathCache: MutableMap<String, Long>,
    maxDedupEntries: Int,
    now: Long,
) {
    val iterator = pathCache.entries.iterator()
    while (iterator.hasNext()) {
        val entry = iterator.next()
        if (now - entry.value >= DEDUPLICATION_WINDOW_MS) {
            iterator.remove()
        }
    }
    while (pathCache.size >= maxDedupEntries) {
        val oldestKey = pathCache.minByOrNull { it.value }?.key ?: break
        pathCache.remove(oldestKey)
    }
}

private fun classifyOpenMode(flags: Long): String =
    when (LinuxOpenFlags.classifyMode(flags)) {
        OpenAccessMode.PATH_ONLY -> "O_PATH"
        OpenAccessMode.WRITE -> "WRITE"
        OpenAccessMode.READ -> "READ"
    }
