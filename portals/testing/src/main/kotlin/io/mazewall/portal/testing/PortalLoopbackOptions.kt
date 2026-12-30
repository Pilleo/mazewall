// @ref: docs/architecture/portals.md
package io.mazewall.portal.testing

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PortalCallbackLimits
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import java.nio.file.Path

/**
 * Configuration options for [PortalLoopbackHarness.open], avoiding combinatorial `@JvmOverloads`
 * overloads while exposing reply budget, call timeout, `@PortalCallback` limits, adapters,
 * and optional isolated worker classpath.
 */
@MazewallExperimental
@OptIn(MazewallInternal::class)
public data class PortalLoopbackOptions(
    public val maxTotalReplyBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_GROUP_BYTES,
    public val callTimeoutMs: Long = DEFAULT_CALL_TIMEOUT_MS,
    public val callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
    public val typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
    public val implementationClasspath: List<Path> = emptyList(),
) {
    init {
        require(maxTotalReplyBytes > 0L) { "maxTotalReplyBytes must be positive: $maxTotalReplyBytes" }
        require(callTimeoutMs > 0L) { "callTimeoutMs must be positive: $callTimeoutMs" }
    }

    public fun toBuilder(): Builder =
        Builder()
            .maxTotalReplyBytes(maxTotalReplyBytes)
            .callTimeoutMs(callTimeoutMs)
            .callbackLimits(callbackLimits)
            .typeAdapters(typeAdapters)
            .implementationClasspath(implementationClasspath)

    @MazewallExperimental
    public class Builder internal constructor() {
        private var maxTotalReplyBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_GROUP_BYTES
        private var callTimeoutMs: Long = DEFAULT_CALL_TIMEOUT_MS
        private var callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults()
        private var typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList()
        private var implementationClasspath: List<Path> = emptyList()

        public fun maxTotalReplyBytes(bytes: Long): Builder = apply { maxTotalReplyBytes = bytes }

        public fun callTimeoutMs(timeoutMs: Long): Builder = apply { callTimeoutMs = timeoutMs }

        public fun callbackLimits(limits: PortalCallbackLimits): Builder = apply { callbackLimits = limits }

        public fun typeAdapters(adapters: List<PortalTypeAdapter<*, *>>): Builder = apply { typeAdapters = adapters.toList() }

        public fun implementationClasspath(classpath: List<Path>): Builder = apply { implementationClasspath = classpath.toList() }

        public fun build(): PortalLoopbackOptions =
            PortalLoopbackOptions(
                maxTotalReplyBytes = maxTotalReplyBytes,
                callTimeoutMs = callTimeoutMs,
                callbackLimits = callbackLimits,
                typeAdapters = java.util.List.copyOf(typeAdapters),
                implementationClasspath = java.util.List.copyOf(implementationClasspath),
            )
    }

    public companion object {
        public const val DEFAULT_CALL_TIMEOUT_MS: Long = 5_000L

        @JvmStatic
        public fun defaults(): PortalLoopbackOptions = PortalLoopbackOptions()

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
