package io.mazewall.portal

import java.nio.file.Files
import java.nio.file.Path

/** Independently observed Linux process limits rather than the declared worker profile. */
internal data class PortalOpenFileLimit(
    val soft: Long,
    val hard: Long,
) {
    init {
        require(soft >= 0 && soft <= hard) { "invalid worker open-file limits" }
    }

    companion object {
        const val ARGUMENT = "--worker-max-open-files"
        private const val CAP_SYS_RESOURCE = 24
        private val ROW = Regex("Max open files\\s+(\\S+)\\s+(\\S+)\\s+files\\s*")

        fun read(pid: Long): PortalOpenFileLimit {
            val row = Files
                .readAllLines(Path.of("/proc/$pid/limits"))
                .singleOrNull { it.startsWith("Max open files ") }
            val match = row?.let(ROW::matchEntire)
                ?: throw PortalIsolationException("worker open-file limit is missing from procfs")
            return PortalOpenFileLimit(bound(match.groupValues[1]), bound(match.groupValues[2]))
        }

        fun verify(
            pid: Long,
            ceiling: Int,
        ): PortalOpenFileLimit {
            val observed = read(pid)
            if (observed.hard > ceiling) {
                throw PortalIsolationException("worker open-file limit ${observed.soft}/${observed.hard} exceeds configured cap $ceiling")
            }
            requireNoResourcePrivilege(pid)
            Files.newDirectoryStream(Path.of("/proc/$pid/fd")).use { descriptors ->
                val aboveCap = descriptors.firstOrNull { it.fileName.toString().toLong() >= observed.hard }
                if (aboveCap != null) {
                    throw PortalIsolationException("worker descriptor ${aboveCap.fileName} is outside open-file limit ${observed.hard}")
                }
            }
            return observed
        }

        private fun requireNoResourcePrivilege(pid: Long) {
            val permitted = Files
                .readAllLines(Path.of("/proc/$pid/status"))
                .singleOrNull { it.startsWith("CapPrm:") }
                ?.substringAfter(':')
                ?.trim()
                ?.toULongOrNull(16)
                ?: throw PortalIsolationException("worker permitted capabilities are missing or invalid")
            if (permitted and (1uL shl CAP_SYS_RESOURCE) != 0uL) {
                throw PortalIsolationException("worker open-file limit requires CAP_SYS_RESOURCE to be absent")
            }
        }

        private fun bound(value: String): Long =
            if (value == "unlimited") {
                Long.MAX_VALUE
            } else {
                value.toLongOrNull() ?: throw PortalIsolationException("invalid worker open-file limit in procfs")
            }
    }
}
