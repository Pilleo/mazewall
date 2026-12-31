@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package test.statefulhandles

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalHandle

public class ArchiveEntryNotFoundException(
    message: String,
) : Exception(message)

@PortalCallback
public fun interface HandleTestCallback {
    public fun onEvent(tag: String): String
}

@PortalHandle
public interface ArchiveSession : AutoCloseable {
    public fun listEntries(): List<String>

    public fun extractEntry(name: String): PortalBlob

    public suspend fun countEntries(): Int

    public fun readCompanion(
        @PortalGrantFrom("companion") extra: Capability.ReadFd,
    ): String

    @Throws(ArchiveEntryNotFoundException::class)
    public fun requireEntrySize(name: String): Int

    public fun slowRead(
        delayMs: Long,
        name: String,
    ): String

    public fun workerPid(): Long

    public fun haltWorker()

    public override fun close()
}

public interface ZipArchiveService {
    public fun open(
        @PortalGrantFrom("archives") archive: Capability.ReadFd,
    ): ArchiveSession

    public suspend fun openSuspend(
        @PortalGrantFrom("archives") archive: Capability.ReadFd,
    ): ArchiveSession

    public fun runCallback(
        tag: String,
        callback: HandleTestCallback,
    ): String

    public fun pingPid(): Long
}

@PortalHandle
public interface DevHandleSession : AutoCloseable {
    public fun label(): String

    public fun extractBlob(name: String): PortalBlob

    public fun workerPid(): Long

    public fun haltWorker()

    public override fun close()
}

public interface DevHandleService {
    public fun open(label: String): DevHandleSession

    public fun pingPid(): Long
}
