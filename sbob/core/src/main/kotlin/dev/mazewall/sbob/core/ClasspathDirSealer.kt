package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.util.Comparator

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic sealer for multi-JAR `CLASSPATH_DIR` distributions (such as Gradle `installDist`
 * or Jib `/app/{classes,resources,libs}` directories), writing `META-INF/sbob/` side-by-side.
 */
public object ClasspathDirSealer {
    private const val SBOB_DIR_REL = "META-INF/sbob"

    /** Analyzes [appRoot] and seals `META-INF/sbob/` artifacts into [outputDir] (copying files when distinct). */
    public fun sealClasspathDir(
        appRoot: Path,
        outputDir: Path = appRoot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR),
    ): GeneratorResult {
        val rootAttrs = readAttrsOrNull(appRoot)
        if (rootAttrs == null || rootAttrs.isSymbolicLink || !rootAttrs.isDirectory) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "CLASSPATH_DIR root is missing, a symlink, or not a directory: $appRoot",
            )
        }
        val normalizedIn = appRoot.toAbsolutePath().normalize()
        val normalizedOut = outputDir.toAbsolutePath().normalize()
        if (normalizedOut != normalizedIn) {
            validateDistinctOutputDir(normalizedIn, normalizedOut, outputDir)
            copyDirectoryWithoutSymlinks(normalizedIn, normalizedOut)
        }
        cleanSbobDir(normalizedOut)
        val effectiveOptions = options.copy(packagingLayout = PackagingLayout.CLASSPATH_DIR)
        val universe = ExplodedAotUniverse.openClasspathDir(normalizedOut)
        val result = SbobGenerator.analyze(universe, effectiveOptions)
        writeSbobArtifacts(normalizedOut, result)
        val _ = SealVerifier.loadVerifiedClasspathDir(normalizedOut, requireReadOnlyMount = false)
        return result
    }

    private fun validateDistinctOutputDir(
        normalizedIn: Path,
        normalizedOut: Path,
        rawOutputDir: Path,
    ) {
        val outAttrs = readAttrsOrNull(normalizedOut)
        if (outAttrs != null && (outAttrs.isSymbolicLink || !outAttrs.isDirectory)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Output CLASSPATH_DIR is a symbolic link or not a directory: $rawOutputDir",
            )
        }
        val overlaps =
            normalizedOut.startsWith(normalizedIn) ||
                normalizedIn.toRealPath().let { realIn ->
                    val resolvedOut = resolveThroughNearestExistingAncestor(normalizedOut)
                    resolvedOut == realIn || resolvedOut.startsWith(realIn)
                }
        if (overlaps) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Output CLASSPATH_DIR must not overlap or resolve inside input directory: $rawOutputDir",
            )
        }
    }

    private fun resolveThroughNearestExistingAncestor(path: Path): Path {
        var ancestor: Path? = path
        val tail = ArrayDeque<Path>()
        while (ancestor != null && !Files.exists(ancestor, LinkOption.NOFOLLOW_LINKS)) {
            ancestor.fileName?.let { tail.addFirst(it) }
            ancestor = ancestor.parent
        }
        var resolved = ancestor?.toRealPath() ?: return path
        for (segment in tail) {
            resolved = resolved.resolve(segment)
        }
        return resolved.normalize()
    }

    private fun cleanSbobDir(targetRoot: Path) {
        if (!ensureNoSymlinkAncestors(targetRoot, Path.of("META-INF"), createMissingDirs = false)) {
            return
        }
        val sbobDir = targetRoot.resolve(SBOB_DIR_REL)
        val attrs = readAttrsOrNull(sbobDir) ?: return
        if (attrs.isSymbolicLink || !attrs.isDirectory) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Unsafe META-INF/sbob entry in CLASSPATH_DIR: $sbobDir",
            )
        }
        Files.walk(sbobDir).use { stream ->
            val paths = stream.sorted(Comparator.reverseOrder()).toList()
            for (path in paths) {
                if (path == sbobDir) continue
                val childAttrs = readAttrsOrFail(path)
                if (childAttrs.isSymbolicLink || childAttrs.isOther) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Unsafe symlink or special file inside META-INF/sbob: $path",
                    )
                }
                Files.deleteIfExists(path)
            }
        }
    }

    private fun copyDirectoryWithoutSymlinks(
        srcRoot: Path,
        dstRoot: Path,
    ) {
        Files.createDirectories(dstRoot)
        Files.walk(srcRoot).use { stream ->
            for (path in stream.toList()) {
                val attrs = readAttrsOrFail(path)
                if (attrs.isSymbolicLink) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Symbolic link prohibited inside CLASSPATH_DIR root: $path",
                    )
                }
                if (attrs.isOther || (!attrs.isDirectory && !attrs.isRegularFile)) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Special or non-regular file prohibited inside CLASSPATH_DIR root: $path",
                    )
                }
                val rel = srcRoot.relativize(path)
                val relStr = rel.toString().replace('\\', '/')
                if (relStr == SBOB_DIR_REL || relStr.startsWith(SbobSealManifest.SBOB_PREFIX)) continue
                copyEntry(dstRoot, rel, path, attrs)
            }
        }
    }

    private fun copyEntry(
        dstRoot: Path,
        rel: Path,
        src: Path,
        attrs: BasicFileAttributes,
    ) {
        if (attrs.isDirectory) {
            check(ensureNoSymlinkAncestors(dstRoot, rel, createMissingDirs = true))
            return
        }
        val bytes =
            try {
                Files.newInputStream(src, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.readAllBytes() }
            } catch (ex: IOException) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Failed safe NOFOLLOW read inside CLASSPATH_DIR: $src",
                    cause = ex,
                )
            }
        writeFileNoFollow(dstRoot, rel, bytes)
    }

    private fun ensureNoSymlinkAncestors(
        root: Path,
        relPath: Path?,
        createMissingDirs: Boolean,
    ): Boolean {
        if (relPath == null || relPath.toString().isEmpty()) {
            return true
        }
        var cur = root
        for (segment in relPath) {
            cur = cur.resolve(segment)
            val attrs = readAttrsOrNull(cur)
            when {
                attrs != null && (attrs.isSymbolicLink || !attrs.isDirectory) ->
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Unsafe symlink or non-directory ancestor in CLASSPATH_DIR: $cur",
                    )
                attrs == null && createMissingDirs ->
                    try {
                        Files.createDirectory(cur)
                    } catch (ex: IOException) {
                        throw SbobFailureException(
                            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                            "Failed to create directory safely inside CLASSPATH_DIR: $cur",
                            cause = ex,
                        )
                    }
                attrs == null -> return false
            }
        }
        return true
    }

    private fun writeFileNoFollow(
        root: Path,
        relPath: Path,
        bytes: ByteArray,
    ) {
        check(ensureNoSymlinkAncestors(root, relPath.parent, createMissingDirs = true))
        val dest = root.resolve(relPath)
        val existingAttrs = readAttrsOrNull(dest)
        if (existingAttrs != null && (existingAttrs.isSymbolicLink || existingAttrs.isDirectory || existingAttrs.isOther)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Refusing to write through unsafe target in CLASSPATH_DIR: $dest",
            )
        }
        try {
            Files
                .newOutputStream(
                    dest,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS,
                ).use { it.write(bytes) }
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Failed safe NOFOLLOW write inside CLASSPATH_DIR: $dest",
                cause = ex,
            )
        }
    }

    private fun readAttrsOrNull(path: Path): BasicFileAttributes? =
        try {
            Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: IOException) {
            null
        }

    private fun readAttrsOrFail(path: Path): BasicFileAttributes =
        readAttrsOrNull(path)
            ?: throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Unable to stat entry safely inside CLASSPATH_DIR: $path",
            )

    private fun writeSbobArtifacts(
        targetRoot: Path,
        result: GeneratorResult,
    ) {
        val entries =
            mapOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(result.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to result.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to result.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to result.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to result.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to result.sealManifest.toYaml(),
            )
        for ((relPath, content) in entries) {
            writeFileNoFollow(targetRoot, Path.of(relPath), content.toByteArray(StandardCharsets.UTF_8))
        }
    }
}
