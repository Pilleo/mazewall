@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package fixture.handlescallbacks

import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallback
import io.mazewall.portal.PortalGrantFrom
import io.mazewall.portal.PortalHandle
import java.io.IOException

public data class HandleEntry(
    val key: String,
    val count: Int,
)

@PortalHandle
public interface CodegenSessionHandle : AutoCloseable {
    public fun append(entry: HandleEntry): HandleEntry

    public fun summary(): String

    public fun reset()

    public fun readWithGrant(
        @PortalGrantFrom("docs") fd: Capability.ReadFd,
    ): String

    public fun exportBlob(prefix: String): PortalBlob
}

@PortalCallback
public interface CodegenProgressCallback {
    @Throws(IOException::class, IllegalStateException::class)
    public fun onStep(
        step: Int,
        entry: HandleEntry,
    ): HandleEntry

    public fun onNote(message: String?)
}

@PortalCallback
public fun interface CodegenTagFilter {
    public fun accept(tag: String): Boolean
}

public interface CodegenHandlesAndCallbacksService {
    public fun ping(name: String): String

    public fun openSession(name: String): CodegenSessionHandle

    public fun runWithCallbacks(
        label: String,
        progress: CodegenProgressCallback,
        filter: CodegenTagFilter,
    ): HandleEntry

    public fun streamWithCallback(
        seed: String,
        filter: CodegenTagFilter,
    ): PortalBlob
}
