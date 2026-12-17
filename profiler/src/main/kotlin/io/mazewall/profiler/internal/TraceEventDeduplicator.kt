package io.mazewall.profiler.internal

import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.TraceEvent
import java.util.logging.Logger

private const val DEDUPLICATION_WINDOW_MS = 500L
private const val ACCESS_MODE_MASK = 3L
private const val O_WRONLY_FLAG = 1L
private const val O_RDWR_FLAG = 2L
private const val O_CREAT_FLAG = 0x40L
private const val O_TRUNC_FLAG = 0x200L
private const val O_APPEND_FLAG = 0x400L
private const val O_PATH_FLAG = 0x200000L
private const val O_TMPFILE_BIT = 0x400000L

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
    }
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
    when {
        (flags and O_PATH_FLAG) != 0L -> "O_PATH"
        isWriteOpenFlags(flags) -> "WRITE"
        else -> "READ"
    }

private fun isWriteOpenFlags(flags: Long): Boolean {
    val accessMode = flags and ACCESS_MODE_MASK
    return accessMode == O_WRONLY_FLAG ||
        accessMode == O_RDWR_FLAG ||
        (flags and O_CREAT_FLAG) != 0L ||
        (flags and O_TRUNC_FLAG) != 0L ||
        (flags and O_APPEND_FLAG) != 0L ||
        (flags and O_TMPFILE_BIT) != 0L
}
