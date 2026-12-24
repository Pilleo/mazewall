package io.mazewall.portal.spi
import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission

@MazewallInternal
public object RawPortalClasspathValidation {
    public fun validateWorkerRuntimeClasspath(entries: List<Path>): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "workerRuntimeClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} entries"
        }
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            val normalized = validateRawEntryChars(entry, "workerRuntimeClasspath")
            require(!Files.isSymbolicLink(normalized)) {
                "workerRuntimeClasspath entry must not be a symbolic link: $normalized"
            }
            val exists =
                Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS) ||
                    Files.isDirectory(normalized, LinkOption.NOFOLLOW_LINKS)
            require(exists) { "workerRuntimeClasspath entry does not exist: $normalized" }
            val real = normalized.toRealPath()
            require(seen.add(real)) { "duplicate workerRuntimeClasspath entry: $real" }
            validated.add(real)
        }
        requireJoinedLengthWithinBudget(validated, "workerRuntimeClasspath")
        return validated
    }

    public fun validateHandlerClasspath(entries: List<Path>): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "handlerClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} JAR entries"
        }
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            val normalized = validateRawEntryChars(entry, "handlerClasspath")
            require(normalized.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                "handlerClasspath entries must be .jar files: $normalized"
            }
            requireNoSymlinkChain(normalized)
            require(Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
                "handlerClasspath entry must be a regular JAR file: $normalized"
            }
            val permissions = Files.getPosixFilePermissions(normalized, LinkOption.NOFOLLOW_LINKS)
            require(PosixFilePermission.GROUP_WRITE !in permissions && PosixFilePermission.OTHERS_WRITE !in permissions) {
                "handlerClasspath JAR must not be group- or world-writable: $normalized"
            }
            val real = normalized.toRealPath()
            require(seen.add(real)) { "duplicate handlerClasspath entry: $real" }
            validated.add(real)
        }
        requireJoinedLengthWithinBudget(validated, "handlerClasspath")
        return validated
    }

    private fun validateRawEntryChars(
        entry: Path,
        label: String,
    ): Path {
        val raw = entry.toString()
        require(
            raw.isNotEmpty() &&
                '*' !in raw &&
                '\r' !in raw &&
                '\n' !in raw &&
                '\u0000' !in raw &&
                File.pathSeparatorChar !in raw,
        ) {
            "$label entry contains forbidden characters: $raw"
        }
        return entry.toAbsolutePath().normalize()
    }

    internal fun requireNoSymlinkChain(path: Path) {
        var component: Path? = path
        while (component != null) {
            require(!Files.isSymbolicLink(component)) {
                "handlerClasspath path must not traverse symbolic links: $component"
            }
            component = component.parent
        }
    }

    private fun requireJoinedLengthWithinBudget(
        paths: List<Path>,
        label: String,
    ) {
        val joined = paths.joinToString(File.pathSeparator) { it.toString() }
        require(joined.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) {
            "$label exceeds ${PortalMeasurementBudget.MAX_CLASSPATH_CHARS} characters"
        }
    }
}
