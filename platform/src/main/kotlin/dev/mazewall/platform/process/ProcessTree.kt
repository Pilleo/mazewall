package dev.mazewall.platform.process

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.ArrayDeque

private val WHITESPACE_REGEX = Regex("\\s+")

/**
 * Owns [ProcessHandle.descendants] snapshots. The JDK stream holds a kernel view and
 * must be closed; call these helpers instead of using the stream as a fire-and-forget
 * iterable.
 */
@MazewallInternal
public fun Process.destroyForciblyWithDescendants() {
    // Signal via ProcessHandle so OpenJDK's ProcessImpl.destroy() does not close stdout
    // before callers' output pumps drain buffered exit diagnostics; JDK's process reaper
    // still drains and closes the underlying OS pipes on exit.
    val handle = toHandle()
    handle.snapshotDescendants().asReversed().forEach(ProcessHandle::destroyForcibly)
    if (!handle.destroyForcibly() && isAlive) {
        val _ = destroyForcibly()
    }
}

@MazewallInternal
public fun ProcessHandle.snapshotDescendants(): List<ProcessHandle> = descendants().use { children -> children.toList() }

/**
 * Fast Linux descendant PID collector using BFS over `/proc/<pid>/task/<tid>/children`.
 *
 * Returns discovered descendant PIDs in reverse BFS order (leaves before parents) when
 * `/proc/<pid>/task/<tid>/children` is readable for [rootPid], or `null` when that procfs
 * interface is unavailable or unreadable so callers can fall back to [ProcessHandle.snapshotDescendants].
 */
@MazewallInternal
public fun collectDescendantPidsFast(
    rootPid: Int,
    procRoot: Path = Path.of("/proc"),
): List<Int>? {
    val visited = HashSet<Int>()
    visited.add(rootPid)
    val queue = ArrayDeque<Int>()
    queue.addLast(rootPid)
    val descendants = mutableListOf<Int>()
    while (queue.isNotEmpty()) {
        val current = queue.removeFirst()
        val directChildren = readDirectChildPids(procRoot, current)
        if (directChildren == null) {
            if (current == rootPid) return null
            continue
        }
        for (childPid in directChildren) {
            if (visited.add(childPid)) {
                descendants.add(childPid)
                queue.addLast(childPid)
            }
        }
    }
    return descendants.asReversed()
}

private fun readDirectChildPids(
    procRoot: Path,
    pid: Int,
): List<Int>? {
    val taskDir = procRoot.resolve(pid.toString()).resolve("task")
    var sawReadableChildren = false
    val children = mutableListOf<Int>()
    try {
        Files.newDirectoryStream(taskDir).use { stream ->
            for (tidDir in stream) {
                val parsed = readTaskChildrenFile(tidDir.resolve("children")) ?: continue
                sawReadableChildren = true
                children.addAll(parsed)
            }
        }
    } catch (_: IOException) {
        return if (sawReadableChildren) children else null
    } catch (_: SecurityException) {
        return if (sawReadableChildren) children else null
    }
    return if (sawReadableChildren) children else null
}

private fun readTaskChildrenFile(childrenPath: Path): List<Int>? =
    try {
        val raw = Files.readString(childrenPath)
        if (raw.isBlank()) {
            emptyList()
        } else {
            raw.trim().split(WHITESPACE_REGEX).mapNotNull { token ->
                token.toIntOrNull()?.takeIf { it > 0 }
            }
        }
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    }
