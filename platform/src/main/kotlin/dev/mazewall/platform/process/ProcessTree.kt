package dev.mazewall.platform.process

import dev.mazewall.platform.lifecycle.MazewallInternal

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
