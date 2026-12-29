@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] Pinned remote @PortalHandle proxies require java.lang.reflect.Proxy/Method.
@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Marks a worker-side session interface that crosses the portal boundary as an
 * opaque epoch-scoped remote handle rather than a serialized value.
 *
 * Annotated contracts must be interfaces extending [AutoCloseable].
 */
@MazewallInternal
@Target(AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalHandle

/**
 * Immutable 64-bit opaque remote handle token packing `(workerEpoch: Int, slotId: Int)`.
 *
 * Both components are strictly non-negative so negative wire sentinels are rejected on decode.
 */
@MazewallInternal
public class PortalHandleToken(
    public val raw: Long,
) {
    init {
        require(workerEpoch >= 0) { "portal handle workerEpoch must be non-negative: $workerEpoch" }
        require(slotId >= 0) { "portal handle slotId must be non-negative: $slotId" }
    }

    public val workerEpoch: Int
        get() = (raw ushr Int.SIZE_BITS).toInt()

    public val slotId: Int
        get() = raw.toInt()

    public fun isSameEpoch(expectedEpoch: Int): Boolean = workerEpoch == expectedEpoch

    override fun equals(other: Any?): Boolean = other is PortalHandleToken && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    override fun toString(): String = "PortalHandleToken(epoch=$workerEpoch, slot=$slotId)"

    @MazewallInternal
    public companion object {
        private const val SLOT_ID_MASK: Long = 0xFFFF_FFFFL

        @JvmStatic
        public fun pack(
            workerEpoch: Int,
            slotId: Int,
        ): PortalHandleToken {
            require(workerEpoch >= 0) { "portal handle workerEpoch must be non-negative: $workerEpoch" }
            require(slotId >= 0) { "portal handle slotId must be non-negative: $slotId" }
            return PortalHandleToken((workerEpoch.toLong() shl Int.SIZE_BITS) or (slotId.toLong() and SLOT_ID_MASK))
        }

        @JvmStatic
        public fun fromRaw(raw: Long): PortalHandleToken = PortalHandleToken(raw)
    }
}

/**
 * Host-side lifecycle pin for a single remote [@PortalHandle] instance.
 *
 * Validates that the pinned worker epoch still matches [currentEpoch] before any
 * remote method runs, and skips remote close calls once the worker has restarted so
 * a stale token can never close an unrelated handle in a newer worker epoch.
 */
@MazewallInternal
public class PortalHandlePin(
    public val token: PortalHandleToken,
    private val currentEpoch: () -> Int,
    private val onClose: (PortalHandleToken) -> Unit,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)

    public val isClosed: Boolean
        get() = closed.get()

    public fun requireLive(): PortalHandleToken {
        if (closed.get()) {
            throw PortalCallException(
                "portal handle $token is closed",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        val activeEpoch = currentEpoch()
        if (!token.isSameEpoch(activeEpoch)) {
            throw PortalCallException(
                "stale portal handle $token: active workerEpoch is $activeEpoch",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        return token
    }

    public override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val activeEpoch = currentEpoch()
        if (token.isSameEpoch(activeEpoch)) {
            onClose(token)
        }
    }
}

/** Factory helpers for epoch-pinned [@PortalHandle] dynamic proxies. */
@MazewallInternal
public object PortalHandles {
    @JvmStatic
    public fun <T : AutoCloseable> createProxy(
        contract: Class<T>,
        pin: PortalHandlePin,
        invoke: (token: PortalHandleToken, method: Method, args: Array<Any?>) -> Any?,
    ): T {
        require(contract.isInterface) { "${contract.name} must be an interface" }
        require(contract.isAnnotationPresent(PortalHandle::class.java)) {
            "${contract.name} must be annotated with @PortalHandle"
        }
        require(AutoCloseable::class.java.isAssignableFrom(contract)) {
            "${contract.name} must extend AutoCloseable"
        }
        val proxy =
            Proxy.newProxyInstance(contract.classLoader, arrayOf(contract)) { instance, method, arguments ->
                dispatchProxyCall(contract, instance, pin, method, arguments, invoke)
            }
        return contract.cast(proxy)
    }

    /** Registers a broker-authoritative worker death listener on a [PortalRuntime]. */
    @JvmStatic
    public fun onDeath(
        runtime: PortalRuntime,
        listener: java.util.function.Consumer<PortalDeathEvent>,
    ): AutoCloseable = runtime.registerDeathListener(listener)

    /** Registers a broker-authoritative worker death listener on an [IsolatedPortal]. */
    @JvmStatic
    public fun onDeath(
        portal: IsolatedPortal<*>,
        listener: java.util.function.Consumer<PortalDeathEvent>,
    ): AutoCloseable = portal.registerDeathListener(listener)

    // SUPPRESSION-RATIONALE: [kotlin-variance] Array.orEmpty() returns Array<out Any?> which is incompatible with Array<Any?> callback signature.
    @Suppress("UseOrEmpty")
    private fun dispatchProxyCall(
        contract: Class<*>,
        instance: Any,
        pin: PortalHandlePin,
        method: Method,
        arguments: Array<Any?>?,
        invoke: (token: PortalHandleToken, method: Method, args: Array<Any?>) -> Any?,
    ): Any? =
        when {
            method.name == "equals" && method.parameterCount == 1 && method.parameterTypes[0] == Any::class.java ->
                instance === arguments?.singleOrNull()
            method.name == "hashCode" && method.parameterCount == 0 ->
                System.identityHashCode(instance)
            method.name == "toString" && method.parameterCount == 0 ->
                "PortalHandleProxy(${contract.simpleName}, ${pin.token})"
            method.name == "close" && method.parameterCount == 0 -> {
                pin.close()
                null
            }
            else -> invoke(pin.requireLive(), method, arguments ?: emptyArray())
        }
}

/** Internal host-side callback scope for servicing worker `CallbackYield` frames on the caller thread. */
@MazewallInternal
public object PortalCallbacks {
    public fun <T> withHandler(
        maxCallbackHops: Int = io.mazewall.portal.internal.PortalBrokerCallMachine.DEFAULT_MAX_CALLBACK_HOPS,
        handler: (ByteArray) -> ByteArray,
        action: () -> T,
    ): T =
        io.mazewall.portal.internal.PortalCallbackContext.withCallbackHandler(
            io.mazewall.portal.internal
                .PortalCallbackHandler(maxCallbackHops = maxCallbackHops, handle = handler),
            action,
        )
}
