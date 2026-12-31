// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.wire.PortalCallbackScope

/**
 * Marks a narrow host-side callback interface that may be passed as a direct, non-null parameter
 * to a portal contract method.
 *
 * Callbacks are strictly opt-in per outer contract method: methods without `@PortalCallback`
 * parameters incur zero overhead and fail closed (`PROTOCOL_VIOLATION`) if a worker emits
 * `CallbackYield`. Annotated interfaces must be `public` top-level or `public static` nested,
 * non-generic, non-`sealed`, not annotated with `@PortalHandle`, not extending [AutoCloseable],
 * and declare `1..64` abstract non-generic, non-`suspend` methods using value boundary types
 * (no `Capability.ReadFd`, `PortalBlob`, `@PortalInputSnapshotAdapter`, or nested callbacks).
 */
@MustBeDocumented
@Target(AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalCallback

/**
 * `ScopedValue`-backed inspection API for host code executing inside an untrusted worker callback.
 *
 * Host callbacks run inside the broker JVM on the waiting caller thread while an isolated worker
 * process is suspended waiting for a `CallbackReply`. Privileged host services can consult
 * [isInsideWorkerCallback] and [currentCallbackDepth] to refuse ambient operations when invoked
 * on behalf of an untrusted worker.
 */
public object PortalCallbackContext {
    /** Returns `true` if the current dynamic scope is executing inside a worker-initiated host callback. */
    @JvmStatic
    public fun isInsideWorkerCallback(): Boolean = PortalCallbackScope.isInsideWorkerCallback()

    /** Returns the active callback nesting depth (`0` outside any worker callback). */
    @JvmStatic
    public fun currentCallbackDepth(): Int = PortalCallbackScope.currentCallbackDepth()
}

/**
 * Immutable resource and confused-deputy bounds governing opt-in `@PortalCallback` execution.
 *
 * By default ([DEFAULT_MAX_CALLBACK_DEPTH] = `1`), **every** nested portal call (to the same
 * portal or any other portal) from inside a worker callback is denied with
 * [PortalInvocationEvidence.NOT_STARTED]. Raising [maxCallbackDepth] above `1` enables
 * dual-consent, strictly acyclic cross-portal calls up to that depth.
 */
public data class PortalCallbackLimits(
    public val maxCallbacksPerCall: Int = DEFAULT_MAX_CALLBACKS_PER_CALL,
    public val maxCallbackRequestBytes: Int = DEFAULT_MAX_CALLBACK_REQUEST_BYTES,
    public val maxCallbackResponseBytes: Int = DEFAULT_MAX_CALLBACK_RESPONSE_BYTES,
    public val maxCallbackDepth: Int = DEFAULT_MAX_CALLBACK_DEPTH,
) {
    init {
        require(maxCallbacksPerCall in 0..MAX_ALLOWED_CALLBACKS_PER_CALL) {
            "maxCallbacksPerCall ($maxCallbacksPerCall) must be in 0..$MAX_ALLOWED_CALLBACKS_PER_CALL"
        }
        require(maxCallbackRequestBytes in 1..PortalFrame.MAX_PAYLOAD) {
            "maxCallbackRequestBytes ($maxCallbackRequestBytes) must be in 1..${PortalFrame.MAX_PAYLOAD}"
        }
        require(maxCallbackResponseBytes in 1..PortalFrame.MAX_PAYLOAD) {
            "maxCallbackResponseBytes ($maxCallbackResponseBytes) must be in 1..${PortalFrame.MAX_PAYLOAD}"
        }
        require(maxCallbackDepth in 1..MAX_ALLOWED_CALLBACK_DEPTH) {
            "maxCallbackDepth ($maxCallbackDepth) must be in 1..$MAX_ALLOWED_CALLBACK_DEPTH"
        }
    }

    /** Returns a mutable builder pre-populated with all fields of this instance. */
    public fun toBuilder(): Builder =
        Builder()
            .maxCallbacksPerCall(maxCallbacksPerCall)
            .maxCallbackRequestBytes(maxCallbackRequestBytes)
            .maxCallbackResponseBytes(maxCallbackResponseBytes)
            .maxCallbackDepth(maxCallbackDepth)

    public companion object {
        public const val DEFAULT_MAX_CALLBACKS_PER_CALL: Int = 64
        public const val DEFAULT_MAX_CALLBACK_REQUEST_BYTES: Int = 256 * 1024
        public const val DEFAULT_MAX_CALLBACK_RESPONSE_BYTES: Int = 1024 * 1024
        public const val DEFAULT_MAX_CALLBACK_DEPTH: Int = 1
        public const val MAX_ALLOWED_CALLBACKS_PER_CALL: Int = 4_096
        public const val MAX_ALLOWED_CALLBACK_DEPTH: Int = 8

        /** Returns the default callback limits (`maxCallbacksPerCall = 64`, `maxCallbackDepth = 1`). */
        @JvmStatic
        public fun defaults(): PortalCallbackLimits = PortalCallbackLimits()

        /** Returns callback limits that globally disable worker callbacks (`maxCallbacksPerCall = 0`). */
        @JvmStatic
        public fun disabled(): PortalCallbackLimits = PortalCallbackLimits(maxCallbacksPerCall = 0)

        /** Creates a fluent builder for [PortalCallbackLimits]. */
        @JvmStatic
        public fun builder(): Builder = Builder()
    }

    /** Fluent Java/Kotlin builder for [PortalCallbackLimits]. */
    public class Builder internal constructor() {
        private var maxCallbacksPerCall: Int = DEFAULT_MAX_CALLBACKS_PER_CALL
        private var maxCallbackRequestBytes: Int = DEFAULT_MAX_CALLBACK_REQUEST_BYTES
        private var maxCallbackResponseBytes: Int = DEFAULT_MAX_CALLBACK_RESPONSE_BYTES
        private var maxCallbackDepth: Int = DEFAULT_MAX_CALLBACK_DEPTH

        public fun maxCallbacksPerCall(maxCallbacksPerCall: Int): Builder = apply { this.maxCallbacksPerCall = maxCallbacksPerCall }

        public fun maxCallbackRequestBytes(maxCallbackRequestBytes: Int): Builder = apply { this.maxCallbackRequestBytes = maxCallbackRequestBytes }

        public fun maxCallbackResponseBytes(maxCallbackResponseBytes: Int): Builder = apply { this.maxCallbackResponseBytes = maxCallbackResponseBytes }

        public fun maxCallbackDepth(maxCallbackDepth: Int): Builder = apply { this.maxCallbackDepth = maxCallbackDepth }

        public fun build(): PortalCallbackLimits =
            PortalCallbackLimits(
                maxCallbacksPerCall = maxCallbacksPerCall,
                maxCallbackRequestBytes = maxCallbackRequestBytes,
                maxCallbackResponseBytes = maxCallbackResponseBytes,
                maxCallbackDepth = maxCallbackDepth,
            )
    }
}
