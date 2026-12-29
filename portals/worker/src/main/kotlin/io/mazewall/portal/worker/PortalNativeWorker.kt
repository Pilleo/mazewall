// @ref: docs/architecture/portals.md
package io.mazewall.portal.worker

import io.mazewall.portal.Capability

/**
 * Static method dispatcher supplied by a GraalVM Native Image worker binary to
 * [PortalNativeWorker.run].
 *
 * Implementations switch statically on [methodId] (for example, delegating to a generated
 * `<Contract>PortalDispatcher.handle(...)`) with zero runtime classloading or reflection.
 */
public fun interface PortalNativeDispatcher {
    public fun dispatch(
        methodId: Int,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray
}

/**
 * Public Path A entrypoint for static GraalVM Native Image portal workers.
 *
 * Adopts the inherited FD-3 `AF_UNIX` channel, enforces inherited pre-exec Landlock and strict
 * W^X `TSYNC` Seccomp (`allowMmapExec = false`), publishes readiness, and dispatches
 * `PortalMethod.Generated` RPCs to [dispatcher].
 */
public object PortalNativeWorker {
    @JvmStatic
    public fun run(
        args: Array<String>,
        dispatcher: PortalNativeDispatcher,
    ) {
        PortalNativeWorkerMain.runMain(args, adaptDispatcher(dispatcher))
    }

    internal fun adaptDispatcher(dispatcher: PortalNativeDispatcher): PortalNativeWorkerMain.NativeExtraBuiltinDispatch =
        PortalNativeWorkerMain.NativeExtraBuiltinDispatch { method, payload, capabilities ->
            dispatcher.dispatch(method.wire, payload, capabilities)
        }
}
