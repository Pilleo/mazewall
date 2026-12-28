package io.mazewall.portal

/** Composable configuration options for [PortalRuntime.open]. */
public data class PortalRuntimeOptions
    @JvmOverloads
    constructor(
        public val restartBudget: PortalRestartBudget? = null,
        public val submissionLimits: PortalSubmissionLimits = PortalSubmissionLimits(),
        public val capacityBudget: PortalCapacityBudget? = null,
        public val observation: PortalDenialObservation? = null,
        public val replyGroupBytes: Long = DEFAULT_REPLY_GROUP_BYTES,
        public val replyRuntimeBytes: Long = DEFAULT_REPLY_RUNTIME_BYTES,
        public val logSink: PortalWorkerLogSink? = null,
    ) {
        init {
            require(replyGroupBytes > 0L) { "Portal reply group byte budget must be positive" }
            require(replyRuntimeBytes > 0L) { "Portal reply runtime byte budget must be positive" }
        }

        public fun withLogSink(logSink: PortalWorkerLogSink?): PortalRuntimeOptions = copy(logSink = logSink)

        public companion object {
            private const val BYTES_PER_MIB: Long = 1024L * 1024L
            public const val DEFAULT_REPLY_GROUP_BYTES: Long = 256L * BYTES_PER_MIB
            public const val DEFAULT_REPLY_RUNTIME_BYTES: Long = 512L * BYTES_PER_MIB

            /** Returns default runtime options. */
            @JvmStatic
            public fun defaults(): PortalRuntimeOptions = PortalRuntimeOptions()

            /** Creates a fluent builder for [PortalRuntimeOptions]. */
            @JvmStatic
            public fun builder(): Builder = Builder()
        }

        /** Fluent Java/Kotlin builder for [PortalRuntimeOptions]. */
        public class Builder internal constructor() {
            private var restartBudget: PortalRestartBudget? = null
            private var submissionLimits: PortalSubmissionLimits = PortalSubmissionLimits()
            private var capacityBudget: PortalCapacityBudget? = null
            private var observation: PortalDenialObservation? = null
            private var replyGroupBytes: Long = DEFAULT_REPLY_GROUP_BYTES
            private var replyRuntimeBytes: Long = DEFAULT_REPLY_RUNTIME_BYTES
            private var logSink: PortalWorkerLogSink? = null

            public fun restartBudget(restartBudget: PortalRestartBudget?): Builder = apply { this.restartBudget = restartBudget }

            public fun submissionLimits(submissionLimits: PortalSubmissionLimits): Builder = apply { this.submissionLimits = submissionLimits }

            public fun capacityBudget(capacityBudget: PortalCapacityBudget?): Builder = apply { this.capacityBudget = capacityBudget }

            public fun observation(observation: PortalDenialObservation?): Builder = apply { this.observation = observation }

            public fun replyGroupBytes(replyGroupBytes: Long): Builder = apply { this.replyGroupBytes = replyGroupBytes }

            public fun replyRuntimeBytes(replyRuntimeBytes: Long): Builder = apply { this.replyRuntimeBytes = replyRuntimeBytes }

            public fun logSink(logSink: PortalWorkerLogSink?): Builder = apply { this.logSink = logSink }

            public fun build(): PortalRuntimeOptions =
                PortalRuntimeOptions(
                    restartBudget = restartBudget,
                    submissionLimits = submissionLimits,
                    capacityBudget = capacityBudget,
                    observation = observation,
                    replyGroupBytes = replyGroupBytes,
                    replyRuntimeBytes = replyRuntimeBytes,
                    logSink = logSink,
                )
        }
    }
