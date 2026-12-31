package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalBlockIoLimit
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.AsciiRecordCodec
import dev.mazewall.portal.spi.launchDigest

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

    fun appendFields(
        target: StringBuilder,
        heapBytes: Long = maxHeapBytes,
    ) {
        AsciiRecordCodec.appendField(target, "maxHeapBytes", heapBytes)
        AsciiRecordCodec.appendField(target, "memoryMaxBytes", memoryMaxBytes)
        AsciiRecordCodec.appendField(target, "cpuQuotaMicros", cpuQuotaMicros)
        AsciiRecordCodec.appendField(target, "cpuPeriodMicros", cpuPeriodMicros)
        AsciiRecordCodec.appendField(target, "maxTasks", maxTasks)
        AsciiRecordCodec.appendField(target, "maxOpenFiles", maxOpenFiles)
        blockIo.sortedWith(compareBy({ it.major }, { it.minor })).forEach { limit ->
            AsciiRecordCodec.appendField(
                target,
                "blockIo",
                "${limit.major}:${limit.minor}|" +
                    "${limit.readBytesPerSecond ?: "none"}|" +
                    "${limit.writeBytesPerSecond ?: "none"}|" +
                    "${limit.readOperationsPerSecond ?: "none"}|" +
                    "${limit.writeOperationsPerSecond ?: "none"}",
            )
        }
    }

    private fun record(): String =
        buildString {
            AsciiRecordCodec.appendField(this, "format", 1)
            appendFields(this)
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
