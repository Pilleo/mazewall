package io.mazewall.portal

/** Canonical operator/broker agreement for resources applied before isolated-worker authorization. */
internal class PortalIsolatedResourceContract private constructor(
    val maxHeapBytes: Long,
    val memoryMaxBytes: Long?,
    val cpuQuotaMicros: Long?,
    val cpuPeriodMicros: Long?,
    val maxTasks: Int?,
    val maxOpenFiles: Int?,
    val blockIo: List<PortalBlockIoLimit>,
) {
    val identity: String = launchDigest(record())

    private fun record(): String =
        buildString {
            appendLine("format=1")
            appendLine("maxHeapBytes=$maxHeapBytes")
            appendLine("memoryMaxBytes=${memoryMaxBytes ?: "none"}")
            appendLine("cpuQuotaMicros=${cpuQuotaMicros ?: "none"}")
            appendLine("cpuPeriodMicros=${cpuPeriodMicros ?: "none"}")
            appendLine("maxTasks=${maxTasks ?: "none"}")
            appendLine("maxOpenFiles=${maxOpenFiles ?: "none"}")
            blockIo.sortedWith(compareBy({ it.major }, { it.minor })).forEach { limit ->
                appendLine(
                    "blockIo=${limit.major}:${limit.minor}|" +
                        "${limit.readBytesPerSecond ?: "none"}|" +
                        "${limit.writeBytesPerSecond ?: "none"}|" +
                        "${limit.readOperationsPerSecond ?: "none"}|" +
                        "${limit.writeOperationsPerSecond ?: "none"}",
                )
            }
        }

    companion object {
        private const val DEFAULT_MAX_HEAP_BYTES = 64L * 1024L * 1024L
        private const val NANOS_PER_MICROSECOND = 1_000L

        fun from(profile: PortalWorkerProfile): PortalIsolatedResourceContract =
            PortalIsolatedResourceContract(
                maxHeapBytes = profile.maxHeapBytes ?: DEFAULT_MAX_HEAP_BYTES,
                memoryMaxBytes = profile.memoryMaxBytes,
                cpuQuotaMicros = profile.cpuLimit
                    ?.quota
                    ?.toNanos()
                    ?.div(NANOS_PER_MICROSECOND),
                cpuPeriodMicros = profile.cpuLimit
                    ?.period
                    ?.toNanos()
                    ?.div(NANOS_PER_MICROSECOND),
                maxTasks = profile.maxTasks,
                maxOpenFiles = profile.resources.maxOpenFiles,
                blockIo = java.util.List.copyOf(profile.resources.blockIo),
            )
    }
}
