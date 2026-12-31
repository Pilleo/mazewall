package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalContainmentPolicy
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFileAttributeView

@MazewallInternal
public object RawPortalClasspathValidation {
    private val ZIP_LOCAL_FILE_MAGIC: ByteArray = byteArrayOf(0x50, 0x4B, 0x03, 0x04)

    public fun validateWorkerRuntimeClasspath(entries: List<Path>): List<Path> = validateWorkerRuntimeClasspath(entries, PortalContainmentPolicy.LinuxKernelStrict)

    public fun validateWorkerRuntimeClasspath(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
    ): List<Path> {
        val strictMode = isStrictPolicy(policy)
        val trust = if (strictMode) ClasspathTrustContext.currentProcess() else null
        return validateWorkerRuntimeClasspath(entries, policy, trust)
    }

    internal fun validateWorkerRuntimeClasspath(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
        trust: ClasspathTrustContext?,
    ): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "workerRuntimeClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} entries"
        }
        val strictMode = isStrictPolicy(policy)
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            val absolute = validateRawEntryChars(entry, "workerRuntimeClasspath")
            val normalized =
                if (strictMode) {
                    // Check every raw component before lexical normalize() so symlink/.. cannot escape inspection.
                    requireNoSymlinkChain(absolute, "workerRuntimeClasspath")
                    val candidate = absolute.normalize()
                    requireNoSymlinkChain(candidate, "workerRuntimeClasspath")
                    val effectiveTrust = requireNotNull(trust) { "workerRuntimeClasspath trust context required under $policy" }
                    require(candidate.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                        "workerRuntimeClasspath entries must be .jar files under $policy: $candidate"
                    }
                    require(Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)) {
                        "workerRuntimeClasspath entry must be a regular JAR file: $candidate"
                    }
                    requireNonEmptyZipMagic(candidate, "workerRuntimeClasspath")
                    requireJarTrust(candidate, policy, "workerRuntimeClasspath", effectiveTrust)
                    require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(candidate.parent, effectiveTrust)) {
                        "workerRuntimeClasspath parent directory chain must not be writable by untrusted identities: ${candidate.parent}"
                    }
                    candidate
                } else {
                    val canonical = resolveDevEntry(absolute, "workerRuntimeClasspath")
                    val exists =
                        Files.isRegularFile(canonical, LinkOption.NOFOLLOW_LINKS) ||
                            Files.isDirectory(canonical, LinkOption.NOFOLLOW_LINKS)
                    require(exists) { "workerRuntimeClasspath entry does not exist: $canonical" }
                    if (Files.isRegularFile(canonical, LinkOption.NOFOLLOW_LINKS) &&
                        canonical.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true
                    ) {
                        requireNonEmptyZipMagic(canonical, "workerRuntimeClasspath")
                        requireJarTrust(canonical, policy, "workerRuntimeClasspath", trust)
                    }
                    canonical
                }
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
    ): List<Path> {
        val strictMode = isStrictPolicy(policy)
        val trust = if (strictMode) ClasspathTrustContext.currentProcess() else null
        return validateHandlerClasspath(entries, policy, trust)
    }

    internal fun validateHandlerClasspath(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
        trust: ClasspathTrustContext?,
    ): List<Path> =
        validateHandlerClasspathInternal(
            entries = entries,
            policy = policy,
            checkParentDirectoryTrust = isStrictPolicy(policy),
            trust = trust,
        )

    /**
     * Worker-side validation run after pre-exec Landlock is active (where `/proc/self` and
     * unlisted ancestor directories are inaccessible to the worker process).
     */
    @MazewallInternal
    public fun validateHandlerClasspathForWorker(
        entries: List<Path>,
        policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): List<Path> =
        validateHandlerClasspathInternal(
            entries = entries,
            policy = policy,
            checkParentDirectoryTrust = false,
            trust = null,
        )

    private fun validateHandlerClasspathInternal(
        entries: List<Path>,
        policy: PortalContainmentPolicy,
        checkParentDirectoryTrust: Boolean,
        trust: ClasspathTrustContext?,
    ): List<Path> {
        require(entries.isNotEmpty() && entries.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "handlerClasspath must contain 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} JAR entries"
        }
        val strictMode = isStrictPolicy(policy)
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            val absolute = validateRawEntryChars(entry, "handlerClasspath")
            val normalized =
                if (strictMode) {
                    // Check every raw component before lexical normalize() so symlink/.. cannot escape inspection.
                    requireNoSymlinkChain(absolute)
                    val candidate = absolute.normalize()
                    requireNoSymlinkChain(candidate)
                    candidate
                } else {
                    resolveDevEntry(absolute, "handlerClasspath")
                }
            require(normalized.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                "handlerClasspath entries must be .jar files: $normalized"
            }
            require(Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
                "handlerClasspath entry must be a regular JAR file: $normalized"
            }
            requireNonEmptyZipMagic(normalized)
            requireJarTrust(normalized, policy, "handlerClasspath", trust)
            if (checkParentDirectoryTrust) {
                val effectiveTrust = requireNotNull(trust) { "handlerClasspath trust context required under $policy" }
                require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(normalized.parent, effectiveTrust)) {
                    "handlerClasspath parent directory chain must not be writable by untrusted identities: ${normalized.parent}"
                }
            }
            val real = normalized.toRealPath()
            require(seen.add(real)) { "duplicate handlerClasspath entry: $real" }
            validated.add(real)
        }
        requireJoinedLengthWithinBudget(validated, "handlerClasspath")
        return validated
    }

    private fun resolveDevEntry(
        absolute: Path,
        label: String,
    ): Path {
        require(absolute.none { it.toString() == ".." }) {
            "$label path must not contain '..' traversal segments: $absolute"
        }
        return try {
            absolute.toRealPath()
        } catch (missing: java.io.IOException) {
            throw IllegalArgumentException("$label entry does not exist or cannot be resolved: $absolute", missing)
        }
    }

    private fun isStrictPolicy(policy: PortalContainmentPolicy): Boolean =
        when (policy) {
            PortalContainmentPolicy.LinuxKernelStrict,
            PortalContainmentPolicy.LinuxContainerSeccompOnly,
            -> true
            PortalContainmentPolicy.CrossPlatformDevOnly -> false
        }

    private fun requireNonEmptyZipMagic(
        path: Path,
        label: String = "handlerClasspath",
    ) {
        require(Files.size(path) >= ZIP_LOCAL_FILE_MAGIC.size.toLong()) {
            "$label JAR must be non-empty: $path"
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
            "$label JAR must start with ZIP magic header: $path"
        }
    }

    private fun requireJarTrust(
        path: Path,
        policy: PortalContainmentPolicy,
        label: String,
        trust: ClasspathTrustContext?,
    ) {
        val checkPosix =
            isStrictPolicy(policy) ||
                Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS) != null
        if (!checkPosix) return
        val snapshot =
            requireNotNull(PosixPathTrust.readSnapshot(path)) {
                "$label JAR disappeared during validation: $path"
            }
        require(!snapshot.isSymbolicLink && !snapshot.isDirectory) {
            "$label entry must be a regular JAR file: $path"
        }
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        require((permissions and PosixPathTrust.OTHERS_WRITE_BIT) == 0) {
            "$label JAR must not be world-writable: $path"
        }
        require((snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0) {
            "$label JAR must not have setuid or setgid bits set: $path"
        }
        val hasGroupWrite = (permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0
        if (trust != null) {
            require(snapshot.uid == trust.currentUid || snapshot.uid == PosixPathTrust.ROOT_UID) {
                "$label JAR is owned by unexpected uid ${snapshot.uid} (expected ${trust.currentUid} or 0): $path"
            }
            if (hasGroupWrite) {
                require(UserPrivateGroupTrust.isTrustedUpgGroupWritable(path, snapshot, trust)) {
                    "$label JAR must not be group-writable outside a single-member User Private Group without POSIX ACLs: $path"
                }
            }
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

    public fun requireNoSymlinkChain(path: Path): Unit = requireNoSymlinkChain(path, "handlerClasspath")

    public fun requireNoSymlinkChain(
        path: Path,
        label: String,
    ) {
        var component: Path? = path
        while (component != null) {
            require(!Files.isSymbolicLink(component)) {
                "$label path must not traverse symbolic links: $component"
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
