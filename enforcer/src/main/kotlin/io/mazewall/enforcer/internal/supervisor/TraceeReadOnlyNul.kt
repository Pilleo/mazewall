package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.enforcer.memory.SupervisorProcessMemoryReader
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.MazewallException
import io.mazewall.platform.lifecycle.Tid
import java.io.File

/**
 * Locates a NUL byte in a read-only executable mapping of the tracee (typically `vdso`).
 * execveat(AT_EMPTY_PATH) must point pathname at memory the tracee cannot overwrite.
 */
internal object TraceeReadOnlyNul {
    private const val HEX_RADIX = 16
    private const val GROUP_START = 1
    private const val GROUP_END = 2
    private const val GROUP_PERMS = 3
    private val MAP_LINE = Regex("""^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(r[w-][x-])p\s+""")

    context(arena: NativeArena)
    fun find(tid: Tid): Long? =
        readMaps(tid)?.firstNotNullOfOrNull { line ->
            readOnlyExecutableMapping(line)?.let { mapping -> firstNulAddress(tid, mapping) }
        }

    private fun readMaps(tid: Tid): List<String>? {
        val maps = File("/proc/${tid.value}/maps")
        if (!maps.isFile) return null
        return try {
            maps.readLines()
        } catch (_: java.io.IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun readOnlyExecutableMapping(line: String): TraceeMapping? =
        MAP_LINE.find(line)?.let { match ->
            val perms = match.groupValues[GROUP_PERMS]
            val start = match.groupValues[GROUP_START].toLongOrNull(HEX_RADIX)
            val end = match.groupValues[GROUP_END].toLongOrNull(HEX_RADIX)
            if (perms[1] != 'w' && start != null && end != null && end > start) {
                TraceeMapping(start, end)
            } else {
                null
            }
        }

    context(arena: NativeArena)
    private fun firstNulAddress(
        tid: Tid,
        mapping: TraceeMapping,
    ): Long? {
        val sampleLength = minOf(64L, mapping.end - mapping.start).toInt()
        val bytes = try {
            SupervisorProcessMemoryReader.readBytes(tid, mapping.start, sampleLength)
        } catch (_: MazewallException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: IllegalStateException) {
            null
        } catch (_: java.io.IOException) {
            null
        } ?: return null
        return bytes.indexOf(0).takeIf { it >= 0 }?.let { mapping.start + it }
    }

    private data class TraceeMapping(
        val start: Long,
        val end: Long,
    )
}
