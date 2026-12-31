package dev.mazewall.portal.spi
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipFile

/** `(st_dev, st_ino)` identity snapshot taken without following symbolic links. */
internal data class FileIdentity(
    val dev: Long,
    val ino: Long,
) {
    companion object {
        fun read(path: Path): FileIdentity? =
            try {
                val attrs = Files.readAttributes(path, "unix:dev,ino", NOFOLLOW_LINKS)
                FileIdentity(
                    dev = (attrs.getValue("dev") as Number).toLong(),
                    ino = (attrs.getValue("ino") as Number).toLong(),
                )
            } catch (_: NoSuchFileException) {
                null
            }
    }
}

/** Single-pass verification receipt allowing generation capture to skip redundant SHA-256 reads. */
internal data class VerifiedBundleReceipt(
    val sourcePath: Path,
    val sourceDev: Long,
    val sourceIno: Long,
    val sourceSha256: String,
    val entryDigestsByPath: Map<Path, String>,
    val entryIdentitiesByPath: Map<Path, FileIdentity>,
) {
    init {
        require(entryIdentitiesByPath.keys == entryDigestsByPath.keys) {
            "verified bundle entry identities must match entry digests"
        }
    }
}

/** Associates the complete stable cache file set/content with entries of the verified ZIP. */
internal object WorkerBundleIntegrity {
    internal data class VerifiedEntries(
        val digestsByPath: Map<Path, String>,
        val identitiesByPath: Map<Path, FileIdentity>,
    )

    fun verify(
        source: Path,
        directory: Path,
        classpath: List<Path>,
        budget: PortalMeasurementBudget,
        expectedSourceIdentity: FileIdentity? = null,
    ): VerifiedEntries {
        val expected = linkedMapOf<Path, String>()
        var expanded = 0L
        budget.check()
        if (expectedSourceIdentity != null) {
            require(FileIdentity.read(source) == expectedSourceIdentity) {
                "worker bundle source identity changed before verification: $source"
            }
        }
        ZipFile(source.toFile()).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                budget.entry()
                PortalWorkerBundleFormat.requireEntryCount(expected.size + 1)
                val entry = entries.nextElement()
                val relative = archivePath(entry)
                val digest = zip.getInputStream(entry).use { input ->
                    hash(input, budget) {
                    expanded += it
                    PortalWorkerBundleFormat.requireExpandedSize(expanded)
                }
                }
                require(expected.put(relative, digest) == null) { "duplicate worker archive entry" }
            }
        }
        if (expectedSourceIdentity != null) {
            require(FileIdentity.read(source) == expectedSourceIdentity) {
                "worker bundle source identity changed during verification: $source"
            }
        }
        val actual = linkedSetOf<Path>()
        val digestsByPath = linkedMapOf<Path, String>()
        val identitiesByPath = linkedMapOf<Path, FileIdentity>()
        Files.walk(directory, PortalMeasurementBudget.MAX_DEPTH).use { files ->
            val iterator = files.iterator()
            while (iterator.hasNext()) {
                budget.entry()
                val path = iterator.next()
                require(!Files.isSymbolicLink(path)) { "symbolic link in worker cache" }
                if (Files.isDirectory(path, NOFOLLOW_LINKS)) {
                    require(directory.relativize(path).nameCount < PortalMeasurementBudget.MAX_DEPTH) { "worker cache exceeds depth bound" }
                    continue
                }
                val relative = directory.relativize(path)
                if (relative.toString() == ".mazewall-worker-bundle") continue
                require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "nonregular worker cache entry" }
                val expectedDigest = requireNotNull(expected[relative]) { "unexpected worker cache entry: $relative" }
                val identityBefore = requireNotNull(FileIdentity.read(path)) { "worker cache entry disappeared: $relative" }
                val actualDigest = budget.file(path) { hash(it, budget) }
                val identityAfter = FileIdentity.read(path)
                require(identityAfter == identityBefore) { "worker cache entry replaced during verification: $relative" }
                require(expectedDigest == actualDigest) { "worker cache entry changed: $relative" }
                val normalized = path.toAbsolutePath().normalize()
                digestsByPath[normalized] = actualDigest
                identitiesByPath[normalized] = identityBefore
                actual.add(relative)
            }
        }
        require(actual == expected.keys) { "worker cache has missing archive entries" }
        val expectedClasspath = expected.keys
            .filter { it.nameCount == 2 && it.getName(0).toString() == "lib" && it.fileName.toString().endsWith(".jar") }
            .sorted()
            .map(directory::resolve)
        require(classpath == expectedClasspath && classpath.isNotEmpty()) { "worker classpath differs from verified archive entries" }
        return VerifiedEntries(digestsByPath, identitiesByPath)
    }

    private fun archivePath(entry: java.util.zip.ZipEntry): Path {
        val path = Path.of(entry.name)
        require(
            !entry.isDirectory &&
            !path.isAbsolute &&
            '\\' !in entry.name &&
            path.none {
            it.toString() == ".."
        } &&
            path.normalize().toString() != ".mazewall-worker-bundle",
        ) { "unsafe worker archive entry" }
        return path.normalize()
    }

    private fun hash(
        input: InputStream,
        budget: PortalMeasurementBudget,
        consume: (Long) -> Unit = {},
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        var count = budget.read(input, buffer)
        while (count >= 0) {
            consume(count.toLong())
            digest.update(buffer, 0, count)
            count = budget.read(input, buffer)
        }
        return java.util.HexFormat
            .of()
            .formatHex(digest.digest())
    }
}
