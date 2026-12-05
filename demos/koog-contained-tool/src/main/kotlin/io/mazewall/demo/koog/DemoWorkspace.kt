package io.mazewall.demo.koog

import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/** Deletes a synthetic root only after the caller has confirmed physical retirement. */
internal class DemoWorkspace(
    private val root: Path,
    private val retirementConfirmed: () -> Boolean,
) : AutoCloseable {
    override fun close() {
        check(retirementConfirmed()) { "Workspace retained because physical retirement was not established: $root" }
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
    }
}

@Suppress("TooGenericExceptionCaught") // A refused delete must stay attached to the original failure, including Error.
internal fun retainWorkspace(workspace: DemoWorkspace, failure: Throwable) {
    try {
        workspace.close()
    } catch (cleanup: Throwable) {
        if (cleanup !== failure && failure.suppressed.none { it === cleanup }) failure.addSuppressed(cleanup)
    }
}
