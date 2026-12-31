package dev.mazewall.portal.spi
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalIsolationException
import java.nio.file.Files
import java.nio.file.Path

/** Independently observed Linux process limits rather than the declared worker profile. */
@MazewallInternal
public data class PortalOpenFileLimit(
    public val soft: Long,
    public val hard: Long,
) {
    init {
        require(soft >= 0 && soft <= hard) { "invalid worker open-file limits" }
    }

    @MazewallInternal
    public companion object {
        public const val ARGUMENT: String = "--worker-max-open-files"
        private const val CAP_SYS_RESOURCE = 24
        private const val RLIMIT_PAIR_BYTES = 16L
        private val ROW = Regex("Max open files\\s+(\\S+)\\s+(\\S+)\\s+files\\s*")

        public fun readSelf(engine: NativeEngine = LinuxNative.snapshot()): PortalOpenFileLimit =
            NativeArena.ofConfined().use { arena ->
                val bounds = arena.allocate(RLIMIT_PAIR_BYTES)
                engine.process.getOpenFileLimit(bounds).getOrThrow("read worker open-file limit")
                val soft = nativeBound(bounds.readLong(0L))
                val hard = nativeBound(bounds.readLong(Long.SIZE_BYTES.toLong()))
                PortalOpenFileLimit(soft, hard)
            }

        public fun verifySelfWithoutProc(
            ceiling: Int,
            engine: NativeEngine = LinuxNative.snapshot(),
        ): PortalOpenFileLimit {
            val observed = readSelf(engine)
            if (observed.hard > ceiling) {
                throw PortalIsolationException("worker open-file limit ${observed.soft}/${observed.hard} exceeds configured cap $ceiling")
            }
            return observed
        }

        private fun nativeBound(value: Long): Long = if (value < 0L) Long.MAX_VALUE else value

        public fun read(pid: Long): PortalOpenFileLimit {
            val row = Files
                .readAllLines(Path.of("/proc/$pid/limits"))
                .singleOrNull { it.startsWith("Max open files ") }
            val match = row?.let(ROW::matchEntire)
                ?: throw PortalIsolationException("worker open-file limit is missing from procfs")
            return PortalOpenFileLimit(bound(match.groupValues[1]), bound(match.groupValues[2]))
        }

        public fun verify(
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
