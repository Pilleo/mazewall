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
    ) {
        init {
            require(replyGroupBytes > 0L) { "Portal reply group byte budget must be positive" }
            require(replyRuntimeBytes > 0L) { "Portal reply runtime byte budget must be positive" }
        }

        public companion object {
            private const val BYTES_PER_MIB: Long = 1024L * 1024L
            public const val DEFAULT_REPLY_GROUP_BYTES: Long = 256L * BYTES_PER_MIB
            public const val DEFAULT_REPLY_RUNTIME_BYTES: Long = 512L * BYTES_PER_MIB
        }
    }
