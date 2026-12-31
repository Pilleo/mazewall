// @ref: docs/architecture/portals.md
package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.spi.schema.PortalWireSchema

/**
 * Static method dispatcher supplied by a GraalVM Native Image worker binary to
 * [PortalNativeWorker.run].
 *
 * Implementations switch statically on [methodId] (for example, delegating to a generated
 * `<Contract>PortalDispatcher.handle(...)` or matching [PortalNativeWorker.methodId]) with
 * zero runtime classloading or reflection.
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
    /**
     * Computes the deterministic wire method ID for a public method declared on [contract],
     * matching both `Portals.isolate` and `:portals:codegen` stubs without requiring
     * `@MazewallInternal` APIs.
     */
    @JvmStatic
    @OptIn(MazewallInternal::class)
    @Suppress("SpreadOperator") // SUPPRESSION-RATIONALE: [java-interop] Forwards public vararg parameterTypes to Class.getMethod without an extra overload.
    public fun methodId(
        contract: Class<*>,
        methodName: String,
        vararg parameterTypes: Class<*>,
    ): Int {
        require(contract.isInterface) {
            "PortalNativeWorker.methodId requires a contract interface: ${contract.name}"
        }
        require(methodName.isNotBlank()) {
            "PortalNativeWorker.methodId requires a non-blank methodName"
        }
        val method =
            try {
                contract.getMethod(methodName, *parameterTypes)
            } catch (missing: NoSuchMethodException) {
                val signature = parameterTypes.joinToString(", ") { it.typeName }
                throw IllegalArgumentException(
                    "No public contract method ${contract.name}#$methodName($signature)",
                    missing,
                )
            }
        return PortalWireSchema.methodId(contract, method)
    }

    @JvmStatic
    public fun run(
        args: Array<String>,
        dispatcher: PortalNativeDispatcher,
    ) {
        run(args = args, expectedSchemaFingerprint = null, dispatcher = dispatcher)
    }

    /**
     * Runs a static GraalVM Native Image worker declaring its compiled contract schema fingerprint.
     *
     * When the broker launches the binary with `--expected-schema-fingerprint <fp>` and
     * [expectedSchemaFingerprint] is non-null, startup fails closed before containment if the
     * host and binary fingerprints diverge.
     */
    @JvmStatic
    @OptIn(MazewallInternal::class)
    public fun run(
        args: Array<String>,
        expectedSchemaFingerprint: String?,
        dispatcher: PortalNativeDispatcher,
    ) {
        PortalNativeWorkerMain.runMain(
            args = args,
            extraBuiltinDispatch = adaptDispatcher(dispatcher),
            rejectOuterDispatcherWithIsolatePerCall = true,
            compiledSchemaFingerprint = expectedSchemaFingerprint,
        )
    }

    @OptIn(MazewallInternal::class)
    internal fun adaptDispatcher(dispatcher: PortalNativeDispatcher): PortalNativeWorkerMain.NativeExtraBuiltinDispatch =
        PortalNativeWorkerMain.NativeExtraBuiltinDispatch { method, payload, capabilities ->
            dispatcher.dispatch(method.wire, payload, capabilities)
        }
}
