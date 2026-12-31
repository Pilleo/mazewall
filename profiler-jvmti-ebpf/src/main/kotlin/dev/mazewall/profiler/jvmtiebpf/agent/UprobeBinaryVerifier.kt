package dev.mazewall.profiler.jvmtiebpf.agent

import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

internal sealed interface UprobeBinaryVerification {
    data class Matched(
        val mapFilesPath: Path,
        val dev: Long,
        val ino: Long,
    ) : UprobeBinaryVerification

    data class NotMapped(
        val expectedDev: Long,
        val expectedIno: Long,
        val checkedMappings: Int,
    ) : UprobeBinaryVerification

    data class Unreadable(
        val reason: String,
    ) : UprobeBinaryVerification
}

/**
 * Verifies that a target process actually maps the expected agent binary `(st_dev, st_ino)`
 * via `/proc/<pid>/maps` and `/proc/<pid>/map_files/<range>`.
 */
internal object UprobeBinaryVerifier {
    private const val MIN_MAPS_COLUMNS = 2

    fun parseExecutableRanges(mapsContent: String): List<String> =
        mapsContent
            .lineSequence()
            .mapNotNull(::parseExecutableRangeLine)
            .toList()

    fun verifyMappedBinary(
        pid: Int,
        agentLibrary: Path,
        procRoot: Path = Path.of("/proc"),
    ): UprobeBinaryVerification {
        require(pid > 0) { "Target pid must be positive: $pid" }
        require(Files.isRegularFile(agentLibrary)) { "Agent library must be an existing regular file: $agentLibrary" }
        val expectedAttrs =
            try {
                readDevIno(agentLibrary)
            } catch (io: IOException) {
                return UprobeBinaryVerification.Unreadable("Cannot stat agent library $agentLibrary: ${io.message ?: io.javaClass.simpleName}")
            }
        val mapsPath = procRoot.resolve(pid.toString()).resolve("maps")
        val mapFilesDir = procRoot.resolve(pid.toString()).resolve("map_files")
        val mapsContent =
            try {
                Files.readString(mapsPath)
            } catch (io: IOException) {
                return UprobeBinaryVerification.Unreadable("Cannot read $mapsPath: ${io.message ?: io.javaClass.simpleName}")
            }
        return scanMappedRanges(mapsContent, agentLibrary.fileName?.toString(), mapFilesDir, expectedAttrs.first, expectedAttrs.second)
    }

    private fun scanMappedRanges(
        mapsContent: String,
        preferredFileName: String?,
        mapFilesDir: Path,
        expectedDev: Long,
        expectedIno: Long,
    ): UprobeBinaryVerification {
        val orderedRanges = prioritizeRanges(mapsContent, preferredFileName)
        var checked = 0
        for (range in orderedRanges) {
            val mapFilesEntry = mapFilesDir.resolve(range)
            checked++
            val actual =
                try {
                    readDevIno(mapFilesEntry)
                } catch (_: NoSuchFileException) {
                    continue
                } catch (io: IOException) {
                    return UprobeBinaryVerification.Unreadable("Cannot inspect $mapFilesEntry: ${io.message ?: io.javaClass.simpleName}")
                }
            if (actual.first == expectedDev && actual.second == expectedIno) {
                return UprobeBinaryVerification.Matched(mapFilesEntry, actual.first, actual.second)
            }
        }
        return UprobeBinaryVerification.NotMapped(expectedDev, expectedIno, checked)
    }

    private fun prioritizeRanges(
        mapsContent: String,
        preferredFileName: String?,
    ): List<String> {
        val preferred = ArrayList<String>()
        val others = ArrayList<String>()
        for (line in mapsContent.lineSequence()) {
            val range = parseExecutableRangeLine(line) ?: continue
            if (preferredFileName != null && line.endsWith("/$preferredFileName")) {
                preferred.add(range)
            } else {
                others.add(range)
            }
        }
        return preferred + others
    }

    private fun parseExecutableRangeLine(line: String): String? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        val columns = trimmed.split(Regex("\\s+"), limit = MIN_MAPS_COLUMNS + 1)
        if (columns.size < MIN_MAPS_COLUMNS) return null
        val range = columns[0]
        val perms = columns[1]
        return if ('-' in range && 'x' in perms) range else null
    }

    private fun readDevIno(path: Path): Pair<Long, Long> {
        // Follow symlinks (NO LinkOption.NOFOLLOW_LINKS) so magic /proc/<pid>/map_files/<range> entries yield backing file (st_dev, st_ino).
        val attrs = Files.readAttributes(path, "unix:dev,ino")
        val dev = (attrs["dev"] as? Number)?.toLong() ?: throw IOException("Missing unix:dev for $path")
        val ino = (attrs["ino"] as? Number)?.toLong() ?: throw IOException("Missing unix:ino for $path")
        return dev to ino
    }
}
