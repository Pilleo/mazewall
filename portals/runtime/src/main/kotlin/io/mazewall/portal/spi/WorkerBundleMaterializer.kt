@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal.spi
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.ErrnoMapping
import io.mazewall.portal.PortalServiceId
import io.mazewall.portal.PortalWorkerArtifact
import io.mazewall.portal.PortalWorkerArtifactUnavailableException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipFile

/** Verified, extracted worker input; its [classpath] is the sole child-JVM classpath source. */
@MazewallInternal
public data class MaterializedWorkerBundle(
    val directory: Path,
    val classpath: List<Path>,
) {
    init {
        require(classpath.isNotEmpty()) { "materialized worker bundle classpath must not be empty" }
    }
}

/** Verifies and extracts a worker artifact into a digest-addressed cache entry. */
@MazewallInternal
public object WorkerBundleMaterializer {
    private const val completionMarker: String = ".mazewall-worker-bundle"

    @JvmStatic
    public fun materialize(
        artifact: PortalWorkerArtifact,
        cacheDirectory: Path,
    ): MaterializedWorkerBundle = materialize(artifact, cacheDirectory, artifact.sha256)

    /**
     * Materializes under a caller-derived identity. Runtime callers include the
     * immutable bundle digest and the manifest schema in this key.
     */
    @JvmStatic
    public fun materialize(
        artifact: PortalWorkerArtifact,
        cacheDirectory: Path,
        cacheKey: String,
    ): MaterializedWorkerBundle = materialize(artifact, cacheDirectory, cacheKey, ::moveBundle, ::deleteStagingNoFollow)

    internal fun deleteStagingNoFollow(path: Path): Boolean {
        if (Files.exists(path, NOFOLLOW_LINKS)) {
            if (Files.isSymbolicLink(path) || !Files.isDirectory(path, NOFOLLOW_LINKS)) {
                val _ = Files.deleteIfExists(path)
            } else {
                Files.walkFileTree(
                    path,
                    java.util.EnumSet.noneOf(java.nio.file.FileVisitOption::class.java),
                    Int.MAX_VALUE,
                    object : java.nio.file.SimpleFileVisitor<Path>() {
                        override fun visitFile(
                            file: Path,
                            attrs: java.nio.file.attribute.BasicFileAttributes,
                        ): java.nio.file.FileVisitResult {
                            val _ = Files.deleteIfExists(file)
                            return java.nio.file.FileVisitResult.CONTINUE
                        }

                        override fun postVisitDirectory(
                            dir: Path,
                            exc: java.io.IOException?,
                        ): java.nio.file.FileVisitResult {
                            if (exc != null) throw exc
                            val _ = Files.deleteIfExists(dir)
                            return java.nio.file.FileVisitResult.CONTINUE
                        }
                    },
                )
            }
        }
        return Files.notExists(path, NOFOLLOW_LINKS)
    }

    internal fun materialize(
        artifact: PortalWorkerArtifact,
        cacheDirectory: Path,
        cacheKey: String,
        move: (Path, Path) -> Unit,
        deleteStaging: (Path) -> Boolean,
    ): MaterializedWorkerBundle {
        require(cacheKey.isNotBlank()) { "worker bundle cache key must not be blank" }
        val verifiedSource = verifiedArtifactSource(artifact, PortalMeasurementBudget())
        val cache = verifiedCacheDirectory(cacheDirectory)
        val destination = cache.resolve(cacheDirectoryName(artifact, cacheKey)).normalize()
        if (Files.exists(destination, NOFOLLOW_LINKS)) return verifiedMaterialization(verifiedSource, destination, artifact.sha256)
        val staging = Files.createTempDirectory(cache, ".worker-", PosixPathTrust.privateDirectoryAttributes())
        val result =
            io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    require(FileIdentity.read(verifiedSource.path) == verifiedSource.identity) {
                        "worker bundle source identity changed before extraction: ${verifiedSource.path}"
                    }
                    extractBundle(verifiedSource.path, staging)
                    require(FileIdentity.read(verifiedSource.path) == verifiedSource.identity) {
                        "worker bundle source identity changed during extraction: ${verifiedSource.path}"
                    }
                    val marker = staging.resolve(completionMarker)
                    Files.writeString(
                        marker,
                        artifact.sha256.lowercase(Locale.ROOT),
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE,
                    )
                    Files.setPosixFilePermissions(marker, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
                    val _ = verifiedMaterialization(verifiedSource, staging, artifact.sha256)
                    if (publish(staging, destination, move)) {
                        materializedBundle(destination, artifact.sha256)
                    } else {
                        verifiedMaterialization(verifiedSource, destination, artifact.sha256)
                    }
                },
                rollback = { retireStaging(staging, deleteStaging) },
            )
        retireStaging(staging, deleteStaging)
        return result
    }

    internal fun verifiedArtifact(
        artifact: PortalWorkerArtifact,
        budget: PortalMeasurementBudget = PortalMeasurementBudget(),
    ): Path = verifiedArtifactSource(artifact, budget).path

    private data class VerifiedArtifactSource(
        val path: Path,
        val identity: FileIdentity,
        val sha256: String,
    )

    private fun failArtifactUnavailable(source: Path): Nothing = throw PortalWorkerArtifactUnavailableException(PortalServiceId("worker"), source.toString())

    private fun verifiedArtifactSource(
        artifact: PortalWorkerArtifact,
        budget: PortalMeasurementBudget,
    ): VerifiedArtifactSource {
        val source = artifact.path.toAbsolutePath().normalize()
        budget.check()
        if (Files.isSymbolicLink(source) || !Files.isRegularFile(source, NOFOLLOW_LINKS) || !Files.isReadable(source)) {
            failArtifactUnavailable(source)
        }
        PortalWorkerBundleFormat.requireCompressedSize(Files.size(source))
        val identityBefore = FileIdentity.read(source) ?: failArtifactUnavailable(source)
        val digest = MessageDigest.getInstance("SHA-256")
        budget.file(source) { stream ->
            val buffer = ByteArray(8_192)
            while (true) {
                val read = budget.read(stream, buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
        }
        val identityAfter = FileIdentity.read(source)
        if (identityAfter != identityBefore) failArtifactUnavailable(source)
        val encoded = digest.digest().joinToString("") { "%02x".format(Locale.ROOT, it) }
        if (!encoded.equals(artifact.sha256, ignoreCase = true)) failArtifactUnavailable(source)
        return VerifiedArtifactSource(source, identityBefore, encoded)
    }

    private fun verifiedMaterialization(
        source: VerifiedArtifactSource,
        destination: Path,
        digest: String,
    ): MaterializedWorkerBundle =
        materializedBundle(destination, digest).also {
            val _ =
                WorkerBundleIntegrity.verify(
                    source = source.path,
                    directory = it.directory,
                    classpath = it.classpath,
                    budget = PortalMeasurementBudget(),
                    expectedSourceIdentity = source.identity,
                )
        }

    internal fun verifyLaunch(
        artifact: PortalWorkerArtifact,
        classpath: String,
        budget: PortalMeasurementBudget,
    ): VerifiedBundleReceipt {
        budget.check()
        require(classpath.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) { "worker classpath exceeds character bound" }
        val paths = classpath.split(java.io.File.pathSeparator).map(Path::of)
        require(paths.isNotEmpty() && paths.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) { "invalid verified launch classpath" }
        val parentDir = requireNotNull(paths.first().parent) { "worker classpath has no cache root" }
        val directory = requireNotNull(parentDir.parent) { "worker classpath has no cache root" }
        val _ = verifiedPublishedBundle(directory, artifact.sha256, budget)
        val verifiedSource = verifiedArtifactSource(artifact, budget)
        val verifiedEntries =
            WorkerBundleIntegrity.verify(
                source = verifiedSource.path,
                directory = directory,
                classpath = paths,
                budget = budget,
                expectedSourceIdentity = verifiedSource.identity,
            )
        return VerifiedBundleReceipt(
            sourcePath = verifiedSource.path,
            sourceDev = verifiedSource.identity.dev,
            sourceIno = verifiedSource.identity.ino,
            sourceSha256 = verifiedSource.sha256,
            entryDigestsByPath = verifiedEntries.digestsByPath,
            entryIdentitiesByPath = verifiedEntries.identitiesByPath,
        )
    }

    private fun verifiedCacheDirectory(cacheDirectory: Path): Path = VerifiedWorkerCache.directory(cacheDirectory)

    private fun cacheDirectoryName(
        artifact: PortalWorkerArtifact,
        cacheKey: String,
    ): String = if (cacheKey.equals(artifact.sha256, ignoreCase = true)) artifact.sha256.lowercase(Locale.ROOT) else sha256(cacheKey.toByteArray())

    private fun publish(
        staging: Path,
        destination: Path,
        move: (Path, Path) -> Unit,
    ): Boolean =
        try {
            move(staging, destination)
            true
        } catch (_: FileAlreadyExistsException) {
            false
        } catch (_: DirectoryNotEmptyException) {
            false
        } catch (failure: FileSystemException) {
            // Linux's JDK atomic move can surface ENOTEMPTY as a generic FileSystemException.
            val collision = ErrnoMapping.isDirectoryNotEmptyReason(failure.reason)
            if (!collision) throw failure
            false
        }

    private fun retireStaging(
        staging: Path,
        deleteStaging: (Path) -> Boolean,
    ) {
        if (Files.notExists(staging, NOFOLLOW_LINKS)) return
        check(deleteStaging(staging)) { "could not retire worker bundle staging: $staging" }
    }

    private fun moveBundle(
        staging: Path,
        destination: Path,
    ) {
        try {
            Files.move(staging, destination, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(staging, destination)
        }
    }

    private fun extractBundle(
        source: Path,
        staging: Path,
    ) {
        ZipFile(source.toFile()).use { zip ->
            var entryCount = 0
            var extractedBytes = 0L
            zip.entries().asSequence().forEach { entry ->
                PortalWorkerBundleFormat.requireEntryCount(++entryCount)
                val output = safeOutput(staging, entry)
                extractedBytes += copyEntry(zip, entry, output)
                PortalWorkerBundleFormat.requireExpandedSize(extractedBytes)
            }
        }
    }

    private fun safeOutput(
        staging: Path,
        entry: java.util.zip.ZipEntry,
    ): Path {
        require(!entry.isDirectory) { "worker bundle must not contain directory entries: ${entry.name}" }
        val entryPath = Path.of(entry.name)
        require(!entryPath.isAbsolute && '\\' !in entry.name && entryPath.none { it.toString() == ".." }) {
            "unsafe worker bundle entry: ${entry.name}"
        }
        val output = staging.resolve(entry.name).normalize()
        require(output.startsWith(staging)) { "unsafe worker bundle entry: ${entry.name}" }
        if (output.parent == staging.resolve("lib") && output.fileName.toString().endsWith(".jar")) {
            PortalWorkerBundleFormat.requireLibraryName(output.fileName.toString())
        }
        Files.createDirectories(output.parent, PosixPathTrust.privateDirectoryAttributes())
        var dir: Path? = output.parent
        while (dir != null && dir != staging && dir.startsWith(staging)) {
            Files.setPosixFilePermissions(dir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
            dir = dir.parent
        }
        return output
    }

    private fun copyEntry(
        zip: ZipFile,
        entry: java.util.zip.ZipEntry,
        output: Path,
    ): Long {
        var written = 0L
        zip.getInputStream(entry).use { input ->
            Files
                .newByteChannel(
                output,
                setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, NOFOLLOW_LINKS),
                PosixPathTrust.privateFileAttributes(),
            ).use { channel ->
                val buffer = ByteArray(8_192)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    written += read
                    PortalWorkerBundleFormat.requireExpandedSize(written)
                    val chunk = java.nio.ByteBuffer.wrap(buffer, 0, read)
                    while (chunk.hasRemaining()) {
                        channel.write(chunk)
                    }
                }
            }
        }
        val targetPermissions =
            if (output.fileName.toString().endsWith(".jar", ignoreCase = true)) {
                PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS
            } else {
                PosixPathTrust.PRIVATE_FILE_PERMISSIONS
            }
        Files.setPosixFilePermissions(output, targetPermissions)
        return written
    }

    /** Returns the only classpath a materialized worker bundle may contribute. */
    @JvmStatic
    public fun classpath(bundle: Path): String {
        return classpathEntries(bundle).joinToString(java.io.File.pathSeparator) { it.toString() }
    }

    private fun materializedBundle(
        destination: Path,
        digest: String,
    ): MaterializedWorkerBundle {
        val directory = verifiedPublishedBundle(destination, digest)
        return MaterializedWorkerBundle(directory, classpathEntries(directory))
    }

    private fun classpathEntries(bundle: Path): List<Path> {
        val libraryDirectory = bundle.resolve("lib")
        require(Files.isDirectory(libraryDirectory, NOFOLLOW_LINKS)) { "worker bundle does not contain a lib directory: $bundle" }
        val maximumEntries = PortalWorkerBundleFormat.MAX_ENTRIES
        val contents = Files.list(libraryDirectory).use { it.limit((maximumEntries + 1).toLong()).toList() }
        require(contents.size <= maximumEntries) { "worker cache contains too many library entries" }
        val libraries = contents.filter { !Files.isSymbolicLink(it) && Files.isRegularFile(it, NOFOLLOW_LINKS) && it.fileName.toString().endsWith(".jar") }.sorted()
        require(libraries.isNotEmpty()) { "worker bundle does not contain any worker jars: $bundle" }
        libraries.forEach(PortalWorkerBundleFormat::requireClasspathEntry)
        return libraries
    }

    private fun verifiedPublishedBundle(
        destination: Path,
        digest: String,
        budget: PortalMeasurementBudget = PortalMeasurementBudget(),
    ): Path {
        require(!Files.isSymbolicLink(destination) && Files.isDirectory(destination, NOFOLLOW_LINKS)) {
            "worker bundle cache target is not a directory: $destination"
        }
        val marker = destination.resolve(completionMarker)
        require(!Files.isSymbolicLink(marker) && Files.isRegularFile(marker, NOFOLLOW_LINKS)) {
            "worker bundle cache target is unpublished: $destination"
        }
        val markerIdentityBefore = requireNotNull(FileIdentity.read(marker)) {
            "worker bundle cache marker disappeared: $marker"
        }
        val markerText = budget.file(marker) { it.readNBytes(65).toString(Charsets.US_ASCII) }
        val markerIdentityAfter = FileIdentity.read(marker)
        require(markerIdentityAfter == markerIdentityBefore) {
            "worker bundle cache marker replaced during verification: $marker"
        }
        require(markerText == digest.lowercase(Locale.ROOT)) {
            "worker bundle cache target has an unexpected digest: $destination"
        }
        return destination
    }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(Locale.ROOT, it) }
}
