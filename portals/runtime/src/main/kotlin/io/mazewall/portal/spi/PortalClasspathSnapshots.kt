@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal.spi

import io.mazewall.portal.PortalContainmentPolicy
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.net.URI
import java.net.URISyntaxException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.util.HexFormat
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

internal data class PinnedClasspathSnapshot(
    val path: Path,
    val identity: FileIdentity,
)

internal class LazyPortalCacheRoot(
    private val configured: Path,
) {
    private var resolved: Path? = null

    fun requireDir(): Path = resolved ?: VerifiedWorkerCache.directory(configured).also { resolved = it }
}

internal class PortalClasspathResolutionState(
    val strictMode: Boolean,
    val trust: ClasspathTrustContext?,
    val currentUid: Long,
    val cache: LazyPortalCacheRoot,
    val explicitAllowlist: Set<String>,
    val contractClassLoader: ClassLoader?,
) {
    val trustedByModule: LinkedHashMap<String, Path> = LinkedHashMap()
    val guestEntries: ArrayList<Path> = ArrayList()
    val pinned: LinkedHashMap<Path, FileIdentity> = LinkedHashMap()

    fun addTrustedModule(
        moduleName: String,
        path: Path,
        identity: FileIdentity? = null,
        allowDuplicate: Boolean = false,
    ) {
        val previous = if (allowDuplicate) trustedByModule.putIfAbsent(moduleName, path) else trustedByModule.put(moduleName, path)
        if (!allowDuplicate) {
            require(previous == null) { "duplicate trusted Mazewall runtime module '$moduleName': $path" }
        }
        if (previous == null && identity != null) {
            pinned[path] = identity
        }
    }
}

internal object PortalClasspathSnapshots {
    const val WORKER_DEPS_RESOURCE: String = "META-INF/mazewall/worker-deps.txt"
    private const val WORKER_MODULE: String = "io.mazewall.portal.worker"
    internal val REQUIRED_MODULES: Set<String> =
        setOf(
            "io.mazewall.platform",
            "io.mazewall.enforcer",
            "io.mazewall.portal.runtime",
            WORKER_MODULE,
            "kotlin.stdlib",
        )
    private const val MAX_SNAPSHOT_ENTRIES: Int = 16_384
    private const val MAX_SNAPSHOT_BYTES: Long = 64L * 1024L * 1024L
    private const val MAX_ALLOWLIST_BYTES: Int = 64 * 1024
    private const val COPY_BUFFER_BYTES: Int = 8_192
    private const val STRICT_READ_ONLY_MODE: Int = 0b100_000_000 // 0400
    private const val OCTAL_RADIX: Int = 8
    private const val MODE_OCTAL_WIDTH: Int = 4
    private val DETERMINISTIC_FILE_TIME: FileTime = FileTime.from(Instant.EPOCH)
    private val DETERMINISTIC_LOCAL_TIME: LocalDateTime = LocalDateTime.of(1980, 1, 1, 0, 0, 0)
    private val DETERMINISTIC_LOCAL_TIME_UTC: FileTime = FileTime.from(DETERMINISTIC_LOCAL_TIME.toInstant(ZoneOffset.UTC))

    private val MERGED_RUNTIME_MARKERS: Map<String, String> =
        linkedMapOf(
            "io/mazewall/portal/Portals.class" to "io.mazewall.portal.runtime",
            "io/mazewall/platform/engine/NativeEngine.class" to "io.mazewall.platform",
            "io/mazewall/enforcer/api/ProcessLockdown.class" to "io.mazewall.enforcer",
            "io/mazewall/portal/worker/PortalWorkerMain.class" to WORKER_MODULE,
        )

    fun isStrictPolicy(policy: PortalContainmentPolicy): Boolean =
        when (policy) {
            PortalContainmentPolicy.LinuxKernelStrict,
            PortalContainmentPolicy.LinuxContainerSeccompOnly,
            -> true
            PortalContainmentPolicy.CrossPlatformDevOnly -> false
        }

    fun isJarFileName(path: Path): Boolean = path.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true

    fun parseSpringBootArchivePath(uri: URI): Path? {
        val raw = uri.toString()
        val inner =
            when {
                raw.startsWith("jar:nested:") -> raw.removePrefix("jar:nested:")
                raw.startsWith("nested:") -> raw.removePrefix("nested:")
                raw.startsWith("jar:file:") -> raw.removePrefix("jar:file:")
                else -> null
            }
        val bootMarker =
            inner?.let { text ->
                when {
                    "/!BOOT-INF/" in text -> "/!BOOT-INF/"
                    "!/BOOT-INF/" in text -> "!/BOOT-INF/"
                    else -> null
                }
            }
        val outerPart = if (inner != null && bootMarker != null) inner.substringBefore(bootMarker).takeIf(String::isNotBlank) else null
        return outerPart?.let(::outerPartToPath)
    }

    private fun outerPartToPath(outerPart: String): Path? =
        try {
            val fileUri = if (outerPart.startsWith("file:")) URI(outerPart) else URI("file://$outerPart")
            Path.of(fileUri).toAbsolutePath()
        } catch (_: URISyntaxException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }

    fun parseWorkerDepsAllowlist(input: InputStream): Set<String> {
        val bytes = input.readNBytes(MAX_ALLOWLIST_BYTES + 1)
        require(bytes.size <= MAX_ALLOWLIST_BYTES) { "$WORKER_DEPS_RESOURCE exceeds $MAX_ALLOWLIST_BYTES bytes" }
        return bytes
            .toString(Charsets.UTF_8)
            .lineSequence()
            .map { it.substringBefore('#').trim() }
            .filter(String::isNotEmpty)
            .mapTo(LinkedHashSet()) { validateAllowlistEntry(it, WORKER_DEPS_RESOURCE) }
    }

    fun validateAllowlistEntry(
        raw: String,
        source: String,
    ): String {
        val entry = raw.trim()
        require(
            entry.isNotEmpty() &&
                entry.endsWith(".jar", ignoreCase = true) &&
                '/' !in entry &&
                '\\' !in entry &&
                ".." !in entry &&
                '*' !in entry &&
                File.pathSeparatorChar !in entry &&
                entry.none { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() },
        ) {
            "invalid allowlist entry in $source (expected a plain .jar filename): '$raw'"
        }
        return entry
    }

    fun validateRawEntryChars(
        entry: Path,
        label: String,
    ) {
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
    }

    fun readTrustedModuleName(entry: Path): String? = readExplicitModuleName(entry)?.takeIf { it in REQUIRED_MODULES }

    fun readExplicitModuleName(entry: Path): String? {
        if (!Files.isRegularFile(entry, NOFOLLOW_LINKS) || !isJarFileName(entry)) return null
        return try {
            ModuleFinder
                .of(entry)
                .findAll()
                .singleOrNull()
                ?.descriptor()
                ?.takeUnless { it.isAutomatic }
                ?.name()
        } catch (_: FindException) {
            null
        }
    }

    fun verifyPinnedFile(
        path: Path,
        expected: FileIdentity,
        expectedUid: Long,
    ): Path {
        val raw = path.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(raw, "portalClasspathSnapshot")
        val normalized = raw.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "portalClasspathSnapshot")
        val identity = readVerifiedFileIdentity(normalized, expectedUid, "portal classpath snapshot")
        require(VerifiedWorkerCache.isTrustedAncestorChain(normalized.parent, expectedUid)) {
            "portal classpath snapshot ancestor chain is not trusted for uid $expectedUid: $normalized"
        }
        require(identity == expected) {
            "portal classpath snapshot identity changed after materialization: $normalized"
        }
        return normalized
    }

    fun snapshotDirectory(
        directory: Path,
        cacheRoot: Path,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
        currentUid: Long,
    ): PinnedClasspathSnapshot {
        val normalized = validateExplodedDirectory(directory, strictMode, trust)
        val collectedFiles = collectDirectoryFiles(normalized)
        val snapshotsDir = VerifiedWorkerCache.directory(cacheRoot.resolve("snapshots"))
        return writeDeterministicJarSnapshot(snapshotsDir, normalized, collectedFiles, strictMode, trust, currentUid)
    }

    private fun validateExplodedDirectory(
        directory: Path,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ): Path {
        validateRawEntryChars(directory, "explodedClasspath")
        val rawAbsolute = directory.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, "explodedClasspath")
        val normalized = rawAbsolute.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "explodedClasspath")
        require(Files.isDirectory(normalized, NOFOLLOW_LINKS)) {
            "exploded classpath entry must be a real non-symlink directory: $normalized"
        }
        if (strictMode) {
            val effectiveTrust = requireNotNull(trust) { "trust context required for exploded directory snapshot" }
            require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(normalized, effectiveTrust)) {
                "exploded classpath directory or ancestor chain must not be writable by untrusted identities: $normalized"
            }
        }
        return normalized
    }

    private fun collectDirectoryFiles(root: Path): List<Pair<String, Path>> {
        val collected = ArrayList<Pair<String, Path>>()
        Files.walkFileTree(
            root,
            emptySet(),
            PortalMeasurementBudget.MAX_DEPTH,
            object : SimpleFileVisitor<Path>() {
                override fun preVisitDirectory(
                    dir: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    require(!attrs.isSymbolicLink && !Files.isSymbolicLink(dir)) {
                        "exploded classpath directory must not contain symbolic links: $dir"
                    }
                    return FileVisitResult.CONTINUE
                }

                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    require(!attrs.isSymbolicLink && !Files.isSymbolicLink(file)) {
                        "exploded classpath directory must not contain symbolic links: $file"
                    }
                    require(attrs.isRegularFile) {
                        "exploded classpath directory must contain only regular files: $file"
                    }
                    require(collected.size < MAX_SNAPSHOT_ENTRIES) {
                        "exploded classpath directory exceeds $MAX_SNAPSHOT_ENTRIES entries: $root"
                    }
                    val relative = root.relativize(file).toString().replace(File.separatorChar, '/')
                    require(relative.isNotEmpty() && !relative.startsWith('/') && ".." !in relative.split('/')) {
                        "unsafe relative path in exploded classpath directory: $relative"
                    }
                    collected.add(relative to file)
                    return FileVisitResult.CONTINUE
                }
            },
        )
        collected.sortBy { it.first }
        return collected
    }

    private fun writeDeterministicJarSnapshot(
        snapshotsDir: Path,
        root: Path,
        collectedFiles: List<Pair<String, Path>>,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
        currentUid: Long,
    ): PinnedClasspathSnapshot {
        val staging = Files.createTempFile(snapshotsDir, ".snapshot-", ".jar", PosixPathTrust.privateFileAttributes())
        var committed = false
        try {
            val hexDigest = writeJarEntries(staging, root, collectedFiles, strictMode, trust)
            val destination = snapshotsDir.resolve("$hexDigest.jar")
            return publishReadOnlyJar(staging, destination, hexDigest, currentUid).also { committed = true }
        } finally {
            if (!committed) Files.deleteIfExists(staging)
        }
    }

    private fun writeJarEntries(
        staging: Path,
        root: Path,
        collectedFiles: List<Pair<String, Path>>,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newOutputStream(staging, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { fileOut ->
            DigestOutputStream(fileOut, digest).use { digestOut ->
                writeSnapshotStream(digestOut, root, collectedFiles, strictMode, trust)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun writeSnapshotStream(
        output: OutputStream,
        root: Path,
        collectedFiles: List<Pair<String, Path>>,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ) {
        var totalBytes = 0L
        JarOutputStream(output).use { jarOut ->
            writeDeterministicManifest(jarOut)
            for ((relative, sourceFile) in collectedFiles) {
                if (relative == "META-INF/MANIFEST.MF") continue
                totalBytes = writeSnapshotFile(jarOut, relative, sourceFile, root, totalBytes, strictMode, trust)
            }
        }
    }

    private fun writeDeterministicManifest(jarOut: JarOutputStream) {
        val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
        val entry = JarEntry("META-INF/MANIFEST.MF").apply { lastModifiedTime = DETERMINISTIC_LOCAL_TIME_UTC }
        jarOut.putNextEntry(entry)
        manifest.write(jarOut)
        jarOut.closeEntry()
    }

    private fun writeSnapshotFile(
        jarOut: JarOutputStream,
        relative: String,
        sourceFile: Path,
        root: Path,
        priorBytes: Long,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ): Long {
        val idBefore =
            requireNotNull(FileIdentity.read(sourceFile)) {
                "exploded classpath file disappeared during snapshot: $sourceFile"
            }
        if (strictMode && trust != null) requireTrustedSourceFile(sourceFile, trust)
        val entry =
            JarEntry(relative).apply {
                timeLocal = DETERMINISTIC_LOCAL_TIME
                lastModifiedTime = DETERMINISTIC_FILE_TIME
            }
        jarOut.putNextEntry(entry)
        val written =
            Files.newInputStream(sourceFile, NOFOLLOW_LINKS).use { input ->
                copyBounded(input, jarOut, priorBytes, MAX_SNAPSHOT_BYTES) {
                    "exploded classpath directory exceeds $MAX_SNAPSHOT_BYTES bytes: $root"
                }
            }
        jarOut.closeEntry()
        require(FileIdentity.read(sourceFile) == idBefore) {
            "exploded classpath file changed during snapshot (TOCTOU): $sourceFile"
        }
        return written
    }

    fun isSpringBootArchive(jarPath: Path): Boolean = SpringBootArchiveExtractor.isSpringBootArchive(jarPath)

    fun extractFromSpringBootArchive(
        archivePath: Path,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ): Unit = SpringBootArchiveExtractor.extract(archivePath, state, includeGuests)

    fun rejectIfMergedUberJar(jarPath: Path) {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !isJarFileName(jarPath)) return
        val matched = findMergedRuntimeMarkers(jarPath)
        if (matched.isEmpty()) return
        val moduleName = readExplicitModuleName(jarPath)
        val isCleanSingleModule = matched.size == 1 && moduleName == matched.single()
        if (isCleanSingleModule) return
        val matchedList = matched.distinct().sorted().joinToString()
        throw IllegalArgumentException(
            "Merged Shadow/Shade uber-JAR detected: $jarPath (contains classes from Mazewall module(s): $matchedList). " +
                "Merged uber-JARs collapse JPMS module boundaries and break the worker trust split between " +
                "--module-path (5 trusted named modules with --enable-native-access=io.mazewall.platform,io.mazewall.enforcer) " +
                "and --guest-classpath (post-TSYNC URLClassLoader with zero native access). " +
                "Remediation: (1) package with Spring Boot bootJar and declare guest JARs in $WORKER_DEPS_RESOURCE " +
                "or PortalIsolateConfig.guestJarAllowlist, (2) distribute the 5 Mazewall runtime JARs separately " +
                "alongside your guest JAR (Gradle installDist / Maven dependency copy), or (3) exclude Mazewall " +
                "runtime modules from Shadow/Shade relocation and keep them on --module-path.",
        )
    }

    private fun findMergedRuntimeMarkers(jarPath: Path): List<String> =
        try {
            ZipFile(jarPath.toFile()).use { zip ->
                MERGED_RUNTIME_MARKERS.entries
                    .filter { (classEntry, _) -> zip.getEntry(classEntry) != null }
                    .map { it.value }
            }
        } catch (_: IOException) {
            emptyList()
        }

    internal fun publishReadOnlyJar(
        staging: Path,
        destination: Path,
        expectedSha256: String,
        currentUid: Long,
    ): PinnedClasspathSnapshot {
        if (Files.exists(destination, NOFOLLOW_LINKS)) {
            Files.deleteIfExists(staging)
            val identity = verifyStrictSnapshotFile(destination, expectedSha256, currentUid, verifyDigest = true)
            return PinnedClasspathSnapshot(destination, identity)
        }
        Files.setPosixFilePermissions(staging, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
        val moved = moveWithoutReplacing(staging, destination)
        val identity = verifyStrictSnapshotFile(destination, expectedSha256, currentUid, verifyDigest = !moved)
        return PinnedClasspathSnapshot(destination, identity)
    }

    private fun moveWithoutReplacing(
        staging: Path,
        destination: Path,
    ): Boolean =
        try {
            try {
                Files.move(staging, destination, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(staging, destination)
            }
            true
        } catch (_: FileAlreadyExistsException) {
            Files.deleteIfExists(staging)
            false
        }

    private fun verifyStrictSnapshotFile(
        path: Path,
        expectedSha256: String,
        currentUid: Long,
        verifyDigest: Boolean,
    ): FileIdentity {
        val identityBefore = readVerifiedFileIdentity(path, currentUid, "portal cache JAR")
        if (verifyDigest) {
            val actualDigest = sha256File(path)
            require(FileIdentity.read(path) == identityBefore) { "portal cache JAR replaced during verification: $path" }
            require(actualDigest.equals(expectedSha256, ignoreCase = true)) { "portal cache JAR digest mismatch for $path" }
        }
        return identityBefore
    }

    private fun readVerifiedFileIdentity(
        path: Path,
        expectedUid: Long,
        label: String,
    ): FileIdentity {
        val attrs =
            Files.readAttributes(path, "unix:dev,ino,uid,mode,nlink,isRegularFile,isSymbolicLink", NOFOLLOW_LINKS)
        val isSymlink = attrs.getValue("isSymbolicLink") as Boolean
        val isRegular = attrs.getValue("isRegularFile") as Boolean
        val nlink = (attrs.getValue("nlink") as Number).toInt()
        val mode = (attrs.getValue("mode") as Number).toInt() and PosixPathTrust.FULL_MODE_MASK
        val uid = (attrs.getValue("uid") as Number).toLong()
        require(!isSymlink && isRegular) { "$label must be a regular non-symlink file: $path" }
        require(nlink == 1) { "$label must not have multiple hardlinks (nlink=$nlink): $path" }
        require(mode == STRICT_READ_ONLY_MODE) {
            "$label must have mode 0400 (got ${mode.toString(OCTAL_RADIX).padStart(MODE_OCTAL_WIDTH, '0')}): $path"
        }
        require(uid == expectedUid) { "$label owned by unexpected uid $uid (expected $expectedUid): $path" }
        return FileIdentity(
            dev = (attrs.getValue("dev") as Number).toLong(),
            ino = (attrs.getValue("ino") as Number).toLong(),
        )
    }

    internal fun requireTrustedSourceFile(
        path: Path,
        trust: ClasspathTrustContext,
    ) {
        val snapshot = requireNotNull(PosixPathTrust.readSnapshot(path)) { "classpath source disappeared during resolution: $path" }
        require(!snapshot.isSymbolicLink && !snapshot.isDirectory) { "classpath source must be a regular file: $path" }
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        require((permissions and PosixPathTrust.OTHERS_WRITE_BIT) == 0) { "classpath source must not be world-writable: $path" }
        require((snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0) { "classpath source must not have setuid or setgid bits set: $path" }
        require(snapshot.uid == trust.currentUid || snapshot.uid == PosixPathTrust.ROOT_UID) { "classpath source owned by unexpected uid ${snapshot.uid}: $path" }
        if ((permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0) {
            require(UserPrivateGroupTrust.isTrustedUpgGroupWritable(path, snapshot, trust)) {
                "classpath source must not be group-writable outside a single-member UPG: $path"
            }
        }
    }

    internal fun copyBounded(
        input: InputStream,
        output: OutputStream,
        priorBytes: Long,
        maxBytes: Long,
        overflowMessage: () -> String,
    ): Long {
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        var total = priorBytes
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            require(total <= maxBytes, overflowMessage)
            output.write(buffer, 0, read)
        }
        return total
    }

    private fun sha256File(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(COPY_BUFFER_BYTES)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}

private object SpringBootArchiveExtractor {
    private const val BOOT_INF_LIB_PREFIX: String = "BOOT-INF/lib/"
    private const val BOOT_INF_CLASSES_WORKER_DEPS: String = "BOOT-INF/classes/${PortalClasspathSnapshots.WORKER_DEPS_RESOURCE}"
    private const val MAX_FAT_JAR_ENTRIES: Int = 4_096
    private const val MAX_SNAPSHOT_ENTRIES: Int = 16_384
    private const val MAX_EXTRACTED_JAR_BYTES: Long = 64L * 1024L * 1024L

    fun isSpringBootArchive(jarPath: Path): Boolean {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(jarPath)) return false
        return try {
            ZipFile(jarPath.toFile()).use { zip ->
                zip
                    .entries()
                    .asSequence()
                    .take(MAX_FAT_JAR_ENTRIES)
                    .any { it.name.startsWith(BOOT_INF_LIB_PREFIX) && it.name.endsWith(".jar", ignoreCase = true) }
            }
        } catch (_: IOException) {
            false
        }
    }

    fun extract(
        archivePath: Path,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ) {
        val normalized = validateArchiveFile(archivePath, state.strictMode, state.trust)
        val archiveIdentityBefore =
            requireNotNull(FileIdentity.read(normalized)) {
                "Spring Boot archive disappeared during resolution: $normalized"
            }
        ZipFile(normalized.toFile()).use { zip ->
            val allowlist = readEffectiveAllowlist(zip, state, includeGuests)
            val bootInfDir by lazy { VerifiedWorkerCache.directory(state.cache.requireDir().resolve("boot-inf")) }
            var scannedEntries = 0
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                require(++scannedEntries <= MAX_FAT_JAR_ENTRIES) {
                    "Spring Boot archive exceeds $MAX_FAT_JAR_ENTRIES entries: $normalized"
                }
                val entry = entries.nextElement()
                if (!isBootInfJarEntry(entry)) continue
                processBootInfJarEntry(zip, entry, state, allowlist, includeGuests) { bootInfDir }
            }
        }
        require(FileIdentity.read(normalized) == archiveIdentityBefore) {
            "Spring Boot archive changed during extraction (TOCTOU): $normalized"
        }
    }

    private fun validateArchiveFile(
        archivePath: Path,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ): Path {
        PortalClasspathSnapshots.validateRawEntryChars(archivePath, "springBootArchive")
        val rawAbsolute = archivePath.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, "springBootArchive")
        val normalized = rawAbsolute.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "springBootArchive")
        require(Files.isRegularFile(normalized, NOFOLLOW_LINKS)) {
            "Spring Boot archive must be a regular non-symlink file: $normalized"
        }
        if (strictMode && trust != null) {
            PortalClasspathSnapshots.requireTrustedSourceFile(normalized, trust)
            require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(normalized.parent, trust)) {
                "Spring Boot archive parent directory chain is not trusted: ${normalized.parent}"
            }
        }
        return normalized
    }

    private fun readEffectiveAllowlist(
        zip: ZipFile,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ): Set<String> {
        val result = LinkedHashSet<String>(state.explicitAllowlist)
        if (!includeGuests) return result
        val embedded = zip.getEntry(BOOT_INF_CLASSES_WORKER_DEPS) ?: zip.getEntry(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE)
        val stream =
            if (embedded != null) {
                zip.getInputStream(embedded)
            } else {
                state.contractClassLoader?.getResourceAsStream(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE)
            }
        stream?.use { result.addAll(PortalClasspathSnapshots.parseWorkerDepsAllowlist(it)) }
        return result
    }

    private fun isBootInfJarEntry(entry: ZipEntry): Boolean =
        !entry.isDirectory &&
            entry.name.startsWith(BOOT_INF_LIB_PREFIX) &&
            entry.name.endsWith(".jar", ignoreCase = true)

    private fun processBootInfJarEntry(
        zip: ZipFile,
        entry: ZipEntry,
        state: PortalClasspathResolutionState,
        allowlist: Set<String>,
        includeGuests: Boolean,
        bootInfDirProvider: () -> Path,
    ) {
        val fileName = validateBootInfJarEntryName(entry.name)
        if (includeGuests && fileName in allowlist) {
            val extracted = extractZipEntry(zip, entry, bootInfDirProvider(), state.currentUid, requireModule = false)
            if (extracted != null) {
                if (state.guestEntries.none { it == extracted.second.path }) {
                    state.guestEntries.add(extracted.second.path)
                }
                state.pinned[extracted.second.path] = extracted.second.identity
            }
        } else if (state.trustedByModule.keys != PortalClasspathSnapshots.REQUIRED_MODULES && zipEntryContainsModuleInfo(zip, entry)) {
            val extracted = extractZipEntry(zip, entry, bootInfDirProvider(), state.currentUid, requireModule = true)
            if (extracted != null) {
                state.addTrustedModule(extracted.first, extracted.second.path, extracted.second.identity, allowDuplicate = true)
            }
        }
    }

    private fun extractZipEntry(
        zip: ZipFile,
        entry: ZipEntry,
        targetDir: Path,
        currentUid: Long,
        requireModule: Boolean,
    ): Pair<String, PinnedClasspathSnapshot>? {
        val staging = Files.createTempFile(targetDir, ".boot-jar-", ".jar", PosixPathTrust.privateFileAttributes())
        var committed = false
        try {
            val hexDigest = streamZipEntryToFile(zip, entry, staging)
            val moduleName = if (requireModule) PortalClasspathSnapshots.readTrustedModuleName(staging) else ""
            if (moduleName == null) return null
            val destination = targetDir.resolve("$hexDigest.jar")
            val snapshot = PortalClasspathSnapshots.publishReadOnlyJar(staging, destination, hexDigest, currentUid)
            committed = true
            return moduleName to snapshot
        } finally {
            if (!committed) Files.deleteIfExists(staging)
        }
    }

    private fun streamZipEntryToFile(
        zip: ZipFile,
        entry: ZipEntry,
        staging: Path,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        zip.getInputStream(entry).use { input ->
            Files.newOutputStream(staging, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { out ->
                DigestOutputStream(out, digest).use { digestOut ->
                    PortalClasspathSnapshots.copyBounded(input, digestOut, 0L, MAX_EXTRACTED_JAR_BYTES) {
                        "Spring Boot nested JAR exceeds $MAX_EXTRACTED_JAR_BYTES bytes: ${entry.name}"
                    }
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun zipEntryContainsModuleInfo(
        zip: ZipFile,
        entry: ZipEntry,
    ): Boolean =
        try {
            zip.getInputStream(entry).use { rawIn ->
                ZipInputStream(rawIn).use { nested ->
                    var count = 0
                    var found = false
                    while (!found && count < MAX_SNAPSHOT_ENTRIES) {
                        val inner = nested.nextEntry ?: break
                        count++
                        found = inner.name == "module-info.class"
                    }
                    found
                }
            }
        } catch (_: IOException) {
            false
        }

    private fun validateBootInfJarEntryName(entryName: String): String {
        require('\\' !in entryName && ".." !in entryName && File.pathSeparatorChar !in entryName) {
            "unsafe Spring Boot BOOT-INF/lib entry name: $entryName"
        }
        val relative = entryName.removePrefix(BOOT_INF_LIB_PREFIX)
        require(relative.isNotEmpty() && '/' !in relative && relative.endsWith(".jar", ignoreCase = true)) {
            "unsafe Spring Boot BOOT-INF/lib entry name: $entryName"
        }
        return relative
    }
}
