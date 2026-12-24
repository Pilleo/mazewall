package io.mazewall.portal.internal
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
    ): Boolean {
        if (uid in accountIds(passwd, 2) || gid in accountIds(group, 2)) return false
        Files.newDirectoryStream(procRoot) { it.fileName.toString().all(Char::isDigit) }.use { processes ->
            for (process in processes) {
                val status =
                    try {
                        Files.readAllLines(process.resolve("status"))
                    } catch (_: NoSuchFileException) {
                        continue
                    }
                val processUid = statusValue(status, "Uid:")
                val processGid = statusValue(status, "Gid:")
                if (processUid == uid || processGid == gid) return false
            }
        }
        return true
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

    private fun statusValue(
        lines: List<String>,
        key: String,
    ): Long =
        lines
            .single { it.startsWith(key) }
            .substringAfter(key)
            .trim()
            .substringBefore('\t')
            .substringBefore(' ')
            .toLong()
}
