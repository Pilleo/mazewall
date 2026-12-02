package io.mazewall.portal

private const val BYTES_PER_MIB = 1024L * 1024
private const val DEFAULT_GROUP_REQUEST_BYTES = 64 * BYTES_PER_MIB
private const val DEFAULT_RUNTIME_REQUEST_BYTES = 256 * BYTES_PER_MIB

/** Limits concurrent request encoding, retained payloads, and transport copies in one runtime. */
public data class PortalSubmissionLimits
    @JvmOverloads
    constructor(
        public val maxRetainedRequestBytes: Long = DEFAULT_GROUP_REQUEST_BYTES,
        public val maxRuntimeRequestBytes: Long = DEFAULT_RUNTIME_REQUEST_BYTES,
    ) {
        init {
            require(maxRetainedRequestBytes > 0) { "Portal group request byte budget must be positive" }
            require(maxRuntimeRequestBytes > 0) { "Portal runtime request byte budget must be positive" }
        }
    }
