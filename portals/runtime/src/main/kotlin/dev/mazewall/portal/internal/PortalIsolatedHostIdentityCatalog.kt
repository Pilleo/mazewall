package dev.mazewall.portal.internal
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/** Fail-closed availability check for operator-reserved numeric worker identities. */
internal object PortalIsolatedHostIdentityCatalog {
    fun isAvailable(
        uid: Long,
        gid: Long,
        procRoot: Path = Path.of("/proc"),
        passwd: Path = Path.of("/etc/passwd"),
        group: Path = Path.of("/etc/group"),
        readStatus: (Path) -> List<String> = Files::readAllLines,
    ): Boolean {
        if (uid in accountIds(passwd, 2) || gid in accountIds(group, 2)) return false
        val conflict =
            Files.newDirectoryStream(procRoot) { it.fileName.toString().all(Char::isDigit) }.use { processes ->
                processes.any { process ->
                    matchesStatus(process.resolve("status"), uid, gid, readStatus) ||
                        matchesTaskStatuses(process, uid, gid, readStatus)
                }
            }
        return !conflict
    }

    private fun matchesTaskStatuses(
        process: Path,
        uid: Long,
        gid: Long,
        readStatus: (Path) -> List<String>,
    ): Boolean {
        val taskDir = process.resolve("task")
        return try {
            Files.newDirectoryStream(taskDir) { it.fileName.toString().all(Char::isDigit) }.use { entries ->
                entries.any { threadDir -> matchesStatus(threadDir.resolve("status"), uid, gid, readStatus) }
            }
        } catch (_: NoSuchFileException) {
            false
        }
    }

    private fun matchesStatus(
        statusPath: Path,
        uid: Long,
        gid: Long,
        readStatus: (Path) -> List<String>,
    ): Boolean {
        val status =
            try {
                readStatus(statusPath)
            } catch (_: NoSuchFileException) {
                return false
            }
        val uids = statusValues(status, "Uid:")
        require(uids.size == CREDENTIAL_COLUMN_COUNT) { "malformed Uid line in $statusPath" }
        val gids = statusValues(status, "Gid:")
        require(gids.size == CREDENTIAL_COLUMN_COUNT) { "malformed Gid line in $statusPath" }
        val groups = optionalStatusValues(status, "Groups:")
        return uid in uids || gid in gids || gid in groups
    }

    private fun accountIds(
        path: Path,
        field: Int,
    ): Set<Long> =
        Files
            .readAllLines(path)
            .asSequence()
            .filter { it.isNotBlank() && !it.startsWith('#') }
            .map { line ->
                val columns = line.split(':')
                require(columns.size > field) { "malformed identity database $path" }
                requireNotNull(columns[field].toLongOrNull()) { "malformed numeric identity in $path" }
            }.toSet()

    private fun statusValues(
        lines: List<String>,
        key: String,
    ): List<Long> =
        lines
            .single { it.startsWith(key) }
            .substringAfter(key)
            .trim()
            .takeIf(String::isNotEmpty)
            ?.split(WHITESPACE)
            ?.map(String::toLong)
            .orEmpty()

    private fun optionalStatusValues(
        lines: List<String>,
        key: String,
    ): List<Long> {
        val matches = lines.filter { it.startsWith(key) }
        if (matches.isEmpty()) return emptyList()
        return matches
            .single()
            .substringAfter(key)
            .trim()
            .takeIf(String::isNotEmpty)
            ?.split(WHITESPACE)
            ?.map(String::toLong)
            .orEmpty()
    }

    private const val CREDENTIAL_COLUMN_COUNT = 4
    private val WHITESPACE = Regex("\\s+")
}
