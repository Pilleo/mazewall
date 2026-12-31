@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.portal.Capability
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.util.LinkedHashMap

internal typealias PortalDispatcherHandler =
    (
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
    ) -> ByteArray

internal typealias PortalCallbackDispatcherHandler =
    (
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
        callbackSink: PortalWorkerCallbackSink?,
    ) -> ByteArray

/** Immutable generated-method dispatch authority published after worker startup. */
internal class PortalDispatcherTable private constructor(
    private val handlers: Map<PortalMethod.Generated, PortalCallbackDispatcherHandler>,
    private val callbackMethods: Set<PortalMethod.Generated>,
) {
    /** Returns `true` when [method] was registered in the dispatcher's `CALLBACK_METHOD_IDS`. */
    public fun supportsCallbacks(method: PortalMethod.Generated): Boolean = method in callbackMethods

    /** Attempts generated dispatch; null when no handler claims [method]. */
    public fun dispatchOrNull(
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
    ): ByteArray? = dispatchOrNull(method, payload, granted, callbackSink = null)

    /** Attempts generated dispatch with an optional call-scoped [callbackSink]; null when unclaimed. */
    public fun dispatchOrNull(
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
        callbackSink: PortalWorkerCallbackSink?,
    ): ByteArray? = handlers[method]?.invoke(method, payload, granted, callbackSink)

    /** Mutable startup-only collector. [build] permanently invalidates this builder. */
    class Builder {
        private val handlers = LinkedHashMap<PortalMethod.Generated, PortalCallbackDispatcherHandler>()
        private val callbackMethods = HashSet<PortalMethod.Generated>()
        private var published: Boolean = false

        public fun register(
            ids: IntArray,
            handler: PortalDispatcherHandler,
        ): Builder =
            registerWithCallbacks(ids, IntArray(0)) { method, payload, granted, _ ->
                handler(method, payload, granted)
            }

        public fun registerWithCallbacks(
            ids: IntArray,
            callbackIds: IntArray,
            handler: PortalCallbackDispatcherHandler,
        ): Builder {
            val target = activeHandlers()
            val methods = ids.map(PortalMethod::Generated)
            val batch = HashSet<PortalMethod.Generated>(methods.size)
            methods.forEach { method ->
                check(batch.add(method) && !target.containsKey(method)) {
                    "duplicate portal method id: ${method.wire}"
                }
            }
            val callbackBatch = HashSet<PortalMethod.Generated>(callbackIds.size)
            callbackIds.forEach { rawId ->
                val callbackMethod = PortalMethod.Generated(rawId)
                check(callbackBatch.add(callbackMethod)) {
                    "duplicate portal callback method id: ${callbackMethod.wire}"
                }
                require(callbackMethod in batch) {
                    "portal callback method id ${callbackMethod.wire} is not declared in METHOD_IDS"
                }
            }
            methods.forEach { method -> target[method] = handler }
            callbackMethods.addAll(callbackBatch)
            return this
        }

        internal fun requireActive() {
            val _ = activeHandlers()
        }

        public fun build(): PortalDispatcherTable {
            val target = activeHandlers()
            val table = PortalDispatcherTable(java.util.Map.copyOf(target), java.util.Set.copyOf(callbackMethods))
            published = true
            target.clear()
            callbackMethods.clear()
            return table
        }

        private fun activeHandlers(): LinkedHashMap<PortalMethod.Generated, PortalCallbackDispatcherHandler> =
            handlers.also {
                check(!published) { "portal dispatcher table builder is already published" }
            }
    }
}
