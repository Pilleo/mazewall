package dev.mazewall.portal

/** Additional per-worker limits measured in the worker kernel's units. */
@ConsistentCopyVisibility
public data class PortalWorkerResourceLimits private constructor(
    public val maxOpenFiles: Int?,
    public val blockIo: List<PortalBlockIoLimit>,
) {
    public companion object {
        internal val none: PortalWorkerResourceLimits = PortalWorkerResourceLimits(null, emptyList())

        @JvmStatic
        @JvmOverloads
        public fun of(
            maxOpenFiles: Int? = null,
            blockIo: List<PortalBlockIoLimit> = emptyList(),
        ): PortalWorkerResourceLimits {
            require(maxOpenFiles == null || maxOpenFiles > 0) { "Portal worker open-file cap must be positive" }
            val devices = java.util.List.copyOf(blockIo)
            require(devices.distinctBy { it.device }.size == devices.size) { "Portal worker block I/O limits contain a duplicate device" }
            return PortalWorkerResourceLimits(maxOpenFiles, devices)
        }
    }
}

/** Rates for one cgroup v2 block device. Omitted rates remain governed by ancestor limits. */
public data class PortalBlockIoLimit(
    public val major: Int,
    public val minor: Int,
    public val readBytesPerSecond: Long? = null,
    public val writeBytesPerSecond: Long? = null,
    public val readOperationsPerSecond: Int? = null,
    public val writeOperationsPerSecond: Int? = null,
) {
    init {
        require(major in 1..MAX_MAJOR && minor in 0..MAX_MINOR) { "invalid Linux block device $major:$minor" }
        require(rates.isNotEmpty() && rates.values.all { it > 0 }) { "Portal block I/O device requires at least one positive rate" }
    }

    internal val device: String get() = "$major:$minor"

    private val rates: Map<String, Long>
        get() = buildMap {
            readBytesPerSecond?.let { put("rbps", it) }
            writeBytesPerSecond?.let { put("wbps", it) }
            readOperationsPerSecond?.let { put("riops", it.toLong()) }
            writeOperationsPerSecond?.let { put("wiops", it.toLong()) }
        }

    internal fun ioMaxCommand(): String = "$device " + rates.entries.joinToString(" ") { (key, value) -> "$key=$value" }

    internal fun isApplied(entries: List<String>): Boolean {
        val line = entries.singleOrNull { it.substringBefore(' ') == device } ?: return false
        val observed = line.split(' ').drop(1).toSet()
        return rates.all { (key, value) -> "$key=$value" in observed }
    }

    private companion object {
        const val MAX_MAJOR = 4095
        const val MAX_MINOR = 1048575
    }
}
