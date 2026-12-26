package io.mazewall.portal.spi
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PortalContainmentPolicy
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission

@MazewallInternal
public object RawPortalClasspathValidation {
    private val ZIP_LOCAL_FILE_MAGIC: ByteArray = byteArrayOf(0x50, 0x4B, 0x03, 0x04)

    public fun validateWorkerRuntimeClasspath(entries: List<Path>): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "workerRuntimeClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} entries"
        }
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            val absolute = validateRawEntryChars(entry, "workerRuntimeClasspath")
            require(!Files.isSymbolicLink(absolute)) {
                "workerRuntimeClasspath entry must not be a symbolic link: $absolute"
            }
            val normalized = absolute.normalize()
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

    public fun validateHandlerClasspath(entries: List<Path>): List<Path> = validateHandlerClasspath(entries, PortalContainmentPolicy.LinuxKernelStrict)

    public fun validateHandlerClasspath(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
    ): List<Path> =
        validateHandlerClasspathInternal(
            entries = entries,
            policy = policy,
            checkParentDirectoryTrust =
                when (policy) {
                    PortalContainmentPolicy.LinuxKernelStrict,
                    PortalContainmentPolicy.LinuxContainerSeccompOnly,
                    -> true
                    PortalContainmentPolicy.CrossPlatformDevOnly -> false
                },
        )

    /**
     * Worker-side validation run after pre-exec Landlock is active (where `/proc/self` and
     * unlisted ancestor directories are inaccessible to the worker process).
     */
    @MazewallInternal
    public fun validateHandlerClasspathForWorker(entries: List<Path>): List<Path> =
        validateHandlerClasspathInternal(
            entries = entries,
            policy = PortalContainmentPolicy.LinuxKernelStrict,
            checkParentDirectoryTrust = false,
        )

    private fun validateHandlerClasspathInternal(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
        checkParentDirectoryTrust: Boolean,
    ): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "handlerClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} JAR entries"
        }
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        val currentUid = if (checkParentDirectoryTrust) PosixPathTrust.currentUid() else 0L
        for (entry in entries) {
            val absolute = validateRawEntryChars(entry, "handlerClasspath")
            // Check every raw component before lexical normalize() so symlink/.. cannot escape inspection.
            requireNoSymlinkChain(absolute)
            val normalized = absolute.normalize()
            require(normalized.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                "handlerClasspath entries must be .jar files: $normalized"
            }
            requireNoSymlinkChain(normalized)
            require(Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
                "handlerClasspath entry must be a regular JAR file: $normalized"
            }
            requireNonEmptyZipMagic(normalized)
            requireJarPermissions(normalized, policy)
            if (checkParentDirectoryTrust) {
                require(VerifiedWorkerCache.isTrustedAncestorChain(normalized.parent, currentUid)) {
                    "handlerClasspath parent directory chain must not be group- or world-writable without sticky bit: ${normalized.parent}"
                }
            }
            val real = normalized.toRealPath()
            require(seen.add(real)) { "duplicate handlerClasspath entry: $real" }
            validated.add(real)
        }
        requireJoinedLengthWithinBudget(validated, "handlerClasspath")
        return validated
    }

    private fun requireNonEmptyZipMagic(path: Path) {
        require(Files.size(path) >= ZIP_LOCAL_FILE_MAGIC.size.toLong()) {
            "handlerClasspath JAR must be non-empty: $path"
        }
        val header = ByteArray(ZIP_LOCAL_FILE_MAGIC.size)
        val read =
            Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                var total = 0
                while (total < header.size) {
                    val count = input.read(header, total, header.size - total)
                    if (count <= 0) break
                    total += count
                }
                total
            }
        require(read == header.size && header.contentEquals(ZIP_LOCAL_FILE_MAGIC)) {
            "handlerClasspath JAR must start with ZIP magic header: $path"
        }
    }

    private fun requireJarPermissions(
        path: Path,
        policy: PortalContainmentPolicy,
    ) {
        val checkPosix =
            when (policy) {
                PortalContainmentPolicy.LinuxKernelStrict,
                PortalContainmentPolicy.LinuxContainerSeccompOnly,
                -> true
                PortalContainmentPolicy.CrossPlatformDevOnly ->
                    Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS) != null
            }
        if (!checkPosix) return
        val permissions = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
        require(PosixFilePermission.GROUP_WRITE !in permissions && PosixFilePermission.OTHERS_WRITE !in permissions) {
            "handlerClasspath JAR must not be group- or world-writable: $path"
        }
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
        return entry.toAbsolutePath()
    }

    public fun requireNoSymlinkChain(path: Path) {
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
