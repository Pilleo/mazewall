@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.time.Duration
import java.util.Objects

/**
 * Immutable configuration for [MazewallProfiler.profileProcess].
 */
@ApiStatus.Experimental
@MazewallExperimental
public class SubprocessProfileOptions private constructor(
    public val timeout: Duration,
    public val postExitDrainGrace: Duration,
    public val maxObservations: Int,
    public val maxOutputBytes: Int,
    stdinBytes: ByteArray,
    public val ioUringMode: SubprocessIoUringMode,
) {
    private val stdinStorage: ByteArray = stdinBytes.copyOf()

    public val stdinBytes: ByteArray
        get() = stdinStorage.copyOf()

    init {
        require(!timeout.isZero && !timeout.isNegative) { "timeout must be positive: $timeout" }
        require(!postExitDrainGrace.isNegative) { "postExitDrainGrace must be non-negative: $postExitDrainGrace" }
        require(maxObservations > 0) { "maxObservations must be positive: $maxObservations" }
        require(maxOutputBytes > 0) { "maxOutputBytes must be positive: $maxOutputBytes" }
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SubprocessProfileOptions &&
                    timeout == other.timeout &&
                    postExitDrainGrace == other.postExitDrainGrace &&
                    maxObservations == other.maxObservations &&
                    maxOutputBytes == other.maxOutputBytes &&
                    stdinStorage.contentEquals(other.stdinStorage) &&
                    ioUringMode == other.ioUringMode
                )

    override fun hashCode(): Int =
        31 * Objects.hash(timeout, postExitDrainGrace, maxObservations, maxOutputBytes, ioUringMode) +
            stdinStorage.contentHashCode()

    override fun toString(): String =
        "SubprocessProfileOptions(" +
            "timeout=$timeout, " +
            "postExitDrainGrace=$postExitDrainGrace, " +
            "maxObservations=$maxObservations, " +
            "maxOutputBytes=$maxOutputBytes, " +
            "stdinBytes=${stdinStorage.size} bytes, " +
            "ioUringMode=$ioUringMode)"

    @ApiStatus.Experimental
    @MazewallExperimental
    public class Builder internal constructor() {
        private var timeout: Duration = DEFAULT_TIMEOUT
        private var postExitDrainGrace: Duration = DEFAULT_DRAIN_GRACE
        private var maxObservations: Int = DEFAULT_MAX_OBSERVATIONS
        private var maxOutputBytes: Int = DEFAULT_MAX_OUTPUT_BYTES
        private var stdinBytes: ByteArray = ByteArray(0)
        private var ioUringMode: SubprocessIoUringMode = SubprocessIoUringMode.DENY

        public fun timeout(timeout: Duration): Builder = apply { this.timeout = timeout }

        public fun postExitDrainGrace(grace: Duration): Builder = apply { this.postExitDrainGrace = grace }

        public fun maxObservations(maxObservations: Int): Builder = apply { this.maxObservations = maxObservations }

        public fun maxOutputBytes(maxOutputBytes: Int): Builder = apply { this.maxOutputBytes = maxOutputBytes }

        public fun stdinBytes(stdinBytes: ByteArray): Builder = apply { this.stdinBytes = stdinBytes.copyOf() }

        public fun ioUringMode(mode: SubprocessIoUringMode): Builder = apply { this.ioUringMode = mode }

        public fun build(): SubprocessProfileOptions =
            SubprocessProfileOptions(
                timeout = timeout,
                postExitDrainGrace = postExitDrainGrace,
                maxObservations = maxObservations,
                maxOutputBytes = maxOutputBytes,
                stdinBytes = stdinBytes,
                ioUringMode = ioUringMode,
            )
    }

    public companion object {
        private val DEFAULT_TIMEOUT: Duration = Duration.ofSeconds(60)
        private val DEFAULT_DRAIN_GRACE: Duration = Duration.ofSeconds(2)
        private const val DEFAULT_MAX_OBSERVATIONS: Int = 100_000
        private const val DEFAULT_MAX_OUTPUT_BYTES: Int = 1024 * 1024
        private val DEFAULT: SubprocessProfileOptions = Builder().build()

        @JvmStatic
        public fun builder(): Builder = Builder()

        @JvmStatic
        public fun defaults(): SubprocessProfileOptions = DEFAULT
    }
}
