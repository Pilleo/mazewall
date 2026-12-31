// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.lang.module.InvalidModuleDescriptorException
import java.lang.module.ModuleDescriptor
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

internal object SpringBootArchiveExtractor {
    internal const val MAX_NESTED_SCAN_BYTES: Long = 16L * 1024L * 1024L
    internal const val MAX_TOTAL_EXTRACTED_BYTES: Long = 512L * 1024L * 1024L
    private const val BOOT_INF_LIB_PREFIX: String = "BOOT-INF/lib/"
    private const val BOOT_INF_CLASSES_PREFIX: String = "BOOT-INF/classes/"
    private const val BOOT_INF_CLASSES_WORKER_DEPS: String = "$BOOT_INF_CLASSES_PREFIX${PortalClasspathSnapshots.WORKER_DEPS_RESOURCE}"
    private const val MANIFEST_ENTRY_NAME: String = "META-INF/MANIFEST.MF"
    private const val MAX_FAT_JAR_ENTRIES: Int = 16_384
    private const val MAX_SNAPSHOT_ENTRIES: Int = 16_384
    private const val MAX_EXTRACTED_JAR_BYTES: Long = 64L * 1024L * 1024L
    private const val MIN_JPMS_RELEASE: Int = 9
    private val CANONICAL_VERSIONED_MODULE_INFO = Regex("^META-INF/versions/([1-9][0-9]*)/module-info\\.class$")

    private class NestedScanLimitExceededException(
        message: String,
    ) : IOException(message)

    private class BoundedInputStream(
        private val delegate: InputStream,
        private val maxBytes: Long,
        private val label: String,
    ) : InputStream() {
        private var bytesRead: Long = 0L

        override fun read(): Int {
            val value = delegate.read()
            if (value >= 0) account(1L)
            return value
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val read = delegate.read(b, off, len)
            if (read > 0) account(read.toLong())
            return read
        }

        private fun account(delta: Long) {
            bytesRead += delta
            if (bytesRead > maxBytes) {
                throw NestedScanLimitExceededException("$label exceeds nested scan limit of $maxBytes bytes")
            }
        }

        override fun close() = delegate.close()
    }

    private class BoundedZipInputStream(
        raw: InputStream,
        private val maxBytes: Long,
        private val label: String,
    ) : ZipInputStream(raw) {
        private var decompressedBytes: Long = 0L

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val read = super.read(b, off, len)
            if (read > 0) {
                decompressedBytes += read.toLong()
                if (decompressedBytes > maxBytes) {
                    throw NestedScanLimitExceededException("$label exceeds nested decompressed scan limit of $maxBytes bytes")
                }
            }
            return read
        }
    }

    private class CumulativeExtractionBudget(
        val maxTotalBytes: Long,
        val archivePath: Path,
    ) {
        var extractedBytes: Long = 0L
    }

    private class ValidatedBootInfEntries(
        val libJars: List<Pair<String, ZipEntry>>,
        val classFiles: List<Pair<String, ZipEntry>>,
    )

    fun isSpringBootArchive(jarPath: Path): Boolean {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(jarPath)) return false
        return try {
            ZipFile(jarPath.toFile()).use { zip ->
                zip
                    .entries()
                    .asSequence()
                    .take(MAX_FAT_JAR_ENTRIES)
                    .any {
                        (it.name.startsWith(BOOT_INF_LIB_PREFIX) && it.name.endsWith(".jar", ignoreCase = true)) ||
                            it.name.startsWith(BOOT_INF_CLASSES_PREFIX)
                    }
            }
        } catch (_: IOException) {
            false
        }
    }

    fun extract(
        archivePath: Path,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
        maxNestedScanBytes: Long = MAX_NESTED_SCAN_BYTES,
        maxTotalExtractedBytes: Long = MAX_TOTAL_EXTRACTED_BYTES,
    ) {
        val normalized = validateArchiveFile(archivePath, state.strictMode, state.trust)
        val priorIncludedGuests = state.processedSpringBootArchives[normalized]
        if (priorIncludedGuests != null && (priorIncludedGuests || !includeGuests)) {
            return
        }
        val archiveIdentityBefore =
            requireNotNull(FileIdentity.read(normalized)) {
                "Spring Boot archive disappeared during resolution: $normalized"
            }
        ZipFile(normalized.toFile()).use { zip ->
            val allowlist = readEffectiveAllowlist(zip, state, includeGuests)
            val bootInfEntries = collectValidatedBootInfEntries(zip, normalized)
            val bootInfDir by lazy { VerifiedWorkerCache.directory(state.cache.requireDir().resolve("boot-inf"), state.strictMode) }
            val bootInfClassesDir by lazy { VerifiedWorkerCache.directory(state.cache.requireDir().resolve("boot-inf-classes"), state.strictMode) }
            val budget = CumulativeExtractionBudget(maxTotalExtractedBytes, normalized)
            for ((fileName, entry) in bootInfEntries.libJars) {
                processBootInfJarEntry(
                    zip = zip,
                    fileName = fileName,
                    entry = entry,
                    state = state,
                    allowlist = allowlist,
                    includeGuests = includeGuests,
                    maxNestedScanBytes = maxNestedScanBytes,
                    budget = budget,
                    bootInfDirProvider = { bootInfDir },
                )
            }
            if (includeGuests && bootInfEntries.classFiles.isNotEmpty()) {
                val snapshot =
                    snapshotBootInfClasses(
                        zip = zip,
                        entries = bootInfEntries.classFiles,
                        targetDir = bootInfClassesDir,
                        currentUid = state.currentUid,
                        budget = budget,
                    )
                if (snapshot != null) {
                    PortalClasspathSnapshots.rejectIfMergedUberJar(snapshot.path)
                    if (state.guestEntries.none { it == snapshot.path }) {
                        state.guestEntries.add(snapshot.path)
                    }
                    state.pinned[snapshot.path] = snapshot.identity
                }
            }
        }
        require(FileIdentity.read(normalized) == archiveIdentityBefore) {
            "Spring Boot archive changed during extraction (TOCTOU): $normalized"
        }
        state.processedSpringBootArchives[normalized] = includeGuests
    }

    internal fun readTrustedModuleNameInStream(
        zip: ZipFile,
        entry: ZipEntry,
        maxScanBytes: Long = MAX_NESTED_SCAN_BYTES,
    ): String? =
        try {
            zip.getInputStream(entry).use { rawIn ->
                BoundedInputStream(rawIn, maxScanBytes, entry.name).use { boundedRaw ->
                    BoundedZipInputStream(boundedRaw, maxScanBytes, entry.name).use { nested ->
                        scanNestedForTrustedModule(nested)
                    }
                }
            }
        } catch (_: IOException) {
            null
        }

    private fun collectValidatedBootInfEntries(
        zip: ZipFile,
        normalized: Path,
    ): ValidatedBootInfEntries {
        val seenLibNames = HashSet<String>()
        val seenClassNames = HashSet<String>()
        val libJars = ArrayList<Pair<String, ZipEntry>>()
        val classFiles = ArrayList<Pair<String, ZipEntry>>()
        var scannedEntries = 0
        val entries = zip.entries()
        while (entries.hasMoreElements()) {
            require(++scannedEntries <= MAX_FAT_JAR_ENTRIES) {
                "Spring Boot archive exceeds $MAX_FAT_JAR_ENTRIES entries: $normalized"
            }
            val entry = entries.nextElement()
            when {
                isBootInfJarEntry(entry) -> {
                    val fileName = validateBootInfJarEntryName(entry.name)
                    require(seenLibNames.add(fileName)) {
                        "duplicate Spring Boot BOOT-INF/lib entry name: ${entry.name}"
                    }
                    libJars.add(fileName to entry)
                }
                isBootInfClassEntry(entry) -> {
                    val relative = validateBootInfClassEntryName(entry.name)
                    require(seenClassNames.add(relative)) {
                        "duplicate Spring Boot BOOT-INF/classes entry name: ${entry.name}"
                    }
                    classFiles.add(relative to entry)
                }
            }
        }
        classFiles.sortBy { it.first }
        return ValidatedBootInfEntries(libJars = libJars, classFiles = classFiles)
    }

    private fun snapshotBootInfClasses(
        zip: ZipFile,
        entries: List<Pair<String, ZipEntry>>,
        targetDir: Path,
        currentUid: Long,
        budget: CumulativeExtractionBudget,
    ): PinnedClasspathSnapshot? {
        val filtered = entries.filterNot { it.first == MANIFEST_ENTRY_NAME }
        if (filtered.isEmpty()) return null
        val staging = Files.createTempFile(targetDir, ".boot-classes-", ".jar", PosixPathTrust.privateFileAttributes())
        var committed = false
        try {
            val hexDigest = writeBootInfClassesJar(zip, filtered, staging, budget)
            val destination = targetDir.resolve("$hexDigest.jar")
            return PortalClasspathSnapshots
                .publishReadOnlyJar(staging, destination, hexDigest, currentUid)
                .also { committed = true }
        } finally {
            if (!committed) Files.deleteIfExists(staging)
        }
    }

    private fun writeBootInfClassesJar(
        zip: ZipFile,
        entries: List<Pair<String, ZipEntry>>,
        staging: Path,
        budget: CumulativeExtractionBudget,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var snapshotBytes = 0L
        Files.newOutputStream(staging, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { fileOut ->
            DigestOutputStream(fileOut, digest).use { digestOut ->
                JarOutputStream(digestOut).use { jarOut ->
                    PortalClasspathSnapshots.writeDeterministicManifest(jarOut)
                    for ((relative, zipEntry) in entries) {
                        val written = writeBootInfClassEntry(zip, relative, zipEntry, jarOut, budget, snapshotBytes)
                        snapshotBytes += written
                        budget.extractedBytes += written
                    }
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun writeBootInfClassEntry(
        zip: ZipFile,
        relative: String,
        zipEntry: ZipEntry,
        jarOut: JarOutputStream,
        budget: CumulativeExtractionBudget,
        snapshotBytes: Long,
    ): Long {
        val remainingTotal = (budget.maxTotalBytes - budget.extractedBytes).coerceAtLeast(0L)
        val remainingSnapshot = (MAX_EXTRACTED_JAR_BYTES - snapshotBytes).coerceAtLeast(0L)
        val hitTotalCap = remainingTotal < remainingSnapshot
        val effectiveLimit = if (hitTotalCap) remainingTotal else remainingSnapshot
        val outEntry =
            JarEntry(relative).apply {
                timeLocal = PortalClasspathSnapshots.DETERMINISTIC_LOCAL_TIME
                lastModifiedTime = PortalClasspathSnapshots.DETERMINISTIC_FILE_TIME
            }
        jarOut.putNextEntry(outEntry)
        val written =
            zip.getInputStream(zipEntry).use { input ->
                PortalClasspathSnapshots.copyBounded(input, jarOut, 0L, effectiveLimit) {
                    bootInfClassesCapMessage(hitTotalCap, budget)
                }
            }
        jarOut.closeEntry()
        return written
    }

    private fun bootInfClassesCapMessage(
        hitTotalCap: Boolean,
        budget: CumulativeExtractionBudget,
    ): String =
        if (hitTotalCap) {
            "Spring Boot extracted entries exceed ${budget.maxTotalBytes} bytes: ${budget.archivePath}"
        } else {
            "Spring Boot BOOT-INF/classes snapshot exceeds $MAX_EXTRACTED_JAR_BYTES bytes: ${budget.archivePath}"
        }

    private fun validateArchiveFile(
        archivePath: Path,
        strictMode: Boolean,
        trust: ClasspathTrustContext?,
    ): Path {
        val normalized = PortalClasspathModules.resolvePathForPolicy(archivePath, strictMode, "springBootArchive")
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
        val result = LinkedHashSet<String>(state.effectiveAllowlist())
        if (!includeGuests) return result
        val embedded = zip.getEntry(BOOT_INF_CLASSES_WORKER_DEPS) ?: zip.getEntry(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE)
        if (embedded != null) {
            zip.getInputStream(embedded).use { result.addAll(PortalClasspathSnapshots.parseWorkerDepsAllowlist(it)) }
        } else {
            val resources = state.contractClassLoader?.getResources(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE)
            while (resources != null && resources.hasMoreElements()) {
                resources.nextElement().openStream().use { result.addAll(PortalClasspathSnapshots.parseWorkerDepsAllowlist(it)) }
            }
        }
        return result
    }

    private fun isBootInfJarEntry(entry: ZipEntry): Boolean =
        !entry.isDirectory &&
            entry.name.startsWith(BOOT_INF_LIB_PREFIX) &&
            entry.name.endsWith(".jar", ignoreCase = true)

    private fun isBootInfClassEntry(entry: ZipEntry): Boolean = !entry.isDirectory && entry.name.startsWith(BOOT_INF_CLASSES_PREFIX)

    private fun processBootInfJarEntry(
        zip: ZipFile,
        fileName: String,
        entry: ZipEntry,
        state: PortalClasspathResolutionState,
        allowlist: Set<String>,
        includeGuests: Boolean,
        maxNestedScanBytes: Long,
        budget: CumulativeExtractionBudget,
        bootInfDirProvider: () -> Path,
    ) {
        if (includeGuests && PortalClasspathSnapshots.matchesAllowlist(fileName, allowlist)) {
            val extracted = extractZipEntry(zip, entry, bootInfDirProvider(), state.currentUid, requireModule = false, budget = budget)
            if (extracted != null) {
                recordAllowlistedEntry(extracted.second, state)
            }
        } else if (state.trustedByModule.keys != PortalClasspathSnapshots.REQUIRED_MODULES &&
            readTrustedModuleNameInStream(zip, entry, maxNestedScanBytes) != null
        ) {
            val extracted = extractZipEntry(zip, entry, bootInfDirProvider(), state.currentUid, requireModule = true, budget = budget)
            if (extracted != null) {
                state.addTrustedModule(extracted.first, extracted.second.path, extracted.second.identity, allowDuplicate = true)
            }
        }
    }

    private fun recordAllowlistedEntry(
        snapshot: PinnedClasspathSnapshot,
        state: PortalClasspathResolutionState,
    ) {
        val trustedModule = PortalClasspathSnapshots.readTrustedModuleName(snapshot.path)
        if (trustedModule != null) {
            state.addTrustedModule(trustedModule, snapshot.path, snapshot.identity, allowDuplicate = true)
        } else {
            PortalClasspathSnapshots.rejectIfMergedUberJar(snapshot.path)
            if (state.guestEntries.none { it == snapshot.path }) {
                state.guestEntries.add(snapshot.path)
            }
            state.pinned[snapshot.path] = snapshot.identity
        }
    }

    private fun extractZipEntry(
        zip: ZipFile,
        entry: ZipEntry,
        targetDir: Path,
        currentUid: Long,
        requireModule: Boolean,
        budget: CumulativeExtractionBudget,
    ): Pair<String, PinnedClasspathSnapshot>? {
        val staging = Files.createTempFile(targetDir, ".boot-jar-", ".jar", PosixPathTrust.privateFileAttributes())
        var committed = false
        try {
            val hexDigest = streamZipEntryToFile(zip, entry, staging, budget)
            val moduleName =
                if (requireModule) {
                    PortalClasspathSnapshots.readTrustedModuleName(staging)
                        ?: run {
                            PortalClasspathSnapshots.rejectIfMergedUberJar(staging)
                            return null
                        }
                } else {
                    ""
                }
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
        budget: CumulativeExtractionBudget,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var entryBytes = 0L
        zip.getInputStream(entry).use { input ->
            Files.newOutputStream(staging, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { out ->
                DigestOutputStream(out, digest).use { digestOut ->
                    val remainingTotal = (budget.maxTotalBytes - budget.extractedBytes).coerceAtLeast(0L)
                    val hitTotalCap = remainingTotal < MAX_EXTRACTED_JAR_BYTES
                    val effectiveLimit = if (hitTotalCap) remainingTotal else MAX_EXTRACTED_JAR_BYTES
                    entryBytes =
                        PortalClasspathSnapshots.copyBounded(input, digestOut, 0L, effectiveLimit) {
                            if (hitTotalCap) {
                                "Spring Boot extracted BOOT-INF/lib JARs exceed ${budget.maxTotalBytes} bytes: ${budget.archivePath}"
                            } else {
                                "Spring Boot nested JAR exceeds $MAX_EXTRACTED_JAR_BYTES bytes: ${entry.name}"
                            }
                        }
                }
            }
        }
        budget.extractedBytes += entryBytes
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun scanNestedForTrustedModule(nested: ZipInputStream): String? {
        var count = 0
        while (count < MAX_SNAPSHOT_ENTRIES) {
            val inner = nested.nextEntry ?: break
            count++
            if (inner.isDirectory || !isModuleInfoEntry(inner.name)) continue
            val moduleName = readExplicitTrustedModuleName(nested)
            if (moduleName != null) return moduleName
        }
        return null
    }

    private fun isModuleInfoEntry(entryName: String): Boolean =
        entryName == "module-info.class" ||
            CANONICAL_VERSIONED_MODULE_INFO
                .matchEntire(entryName)
                ?.groupValues
                ?.get(1)
                ?.toIntOrNull()
                ?.let { it >= MIN_JPMS_RELEASE } == true

    private fun readExplicitTrustedModuleName(nested: ZipInputStream): String? =
        try {
            val descriptor = ModuleDescriptor.read(nested)
            descriptor
                .takeUnless(ModuleDescriptor::isAutomatic)
                ?.name()
                ?.takeIf { it in PortalClasspathSnapshots.REQUIRED_MODULES }
        } catch (_: InvalidModuleDescriptorException) {
            null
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

    private fun validateBootInfClassEntryName(entryName: String): String {
        require(
            '\\' !in entryName &&
                File.pathSeparatorChar !in entryName &&
                entryName.none { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() },
        ) {
            "unsafe Spring Boot BOOT-INF/classes entry name: $entryName"
        }
        val relative = entryName.removePrefix(BOOT_INF_CLASSES_PREFIX)
        require(relative.isNotEmpty() && !relative.startsWith('/') && !relative.endsWith('/')) {
            "unsafe Spring Boot BOOT-INF/classes entry name: $entryName"
        }
        val segments = relative.split('/')
        require(segments.none { it.isEmpty() || it == "." || it == ".." }) {
            "unsafe Spring Boot BOOT-INF/classes entry name: $entryName"
        }
        return relative
    }
}
