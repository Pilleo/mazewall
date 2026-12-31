package dev.mazewall.sbob.core.internal

import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.TreeMap

/**
 * Discovers, deduplicates, and classifies explicit scan paths and directory trees for [XrayArtifactLoader].
 */
internal object XrayArtifactDiscovery {
    fun deduplicatePaths(
        files: Collection<Path>,
        subjectName: String,
        ctx: XrayArtifactLoader.LoadContext,
    ): List<Pair<Path, Path>> {
        val byCanonical = TreeMap<String, Pair<Path, Path>>()
        val seenMissing = HashSet<Path>()
        for (raw in files) {
            val normalized = raw.toAbsolutePath().normalize()
            val canonical = canonicalPathOrSelf(normalized)
            val key = canonical.toString().replace('\\', '/')
            val existing = byCanonical[key]
            if (existing == null) {
                if (Files.exists(normalized)) {
                    byCanonical[key] = canonical to normalized
                } else if (seenMissing.add(normalized)) {
                    val label = pathDisplayName(normalized, subjectName)
                    val reason =
                        if (Files.isSymbolicLink(normalized)) {
                            "Broken or non-regular symlink in scan path list"
                        } else {
                            "Scan path does not exist"
                        }
                    ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(label, reason))
                }
            } else if (!hasRecognizedExtension(existing.second) && hasRecognizedExtension(normalized)) {
                byCanonical[key] = canonical to normalized
            }
        }
        return byCanonical.values.toList()
    }

    fun classifyExplicitPath(
        canonical: Path,
        path: Path,
        nameCounts: Map<String, Int>,
        subjectName: String,
        seenCanonicalFiles: MutableSet<Path>,
        archives: MutableList<Pair<String, Path>>,
        looseClasses: MutableList<Pair<String, Path>>,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        if (Files.isDirectory(path)) {
            val dirPrefix =
                canonical
                    .toString()
                    .replace('\\', '/')
                    .trimEnd('/')
                    .ifEmpty { "/" }
            walkDirectoryInto(canonical, dirPrefix, seenCanonicalFiles, archives, looseClasses, ctx)
            return
        }
        if (!Files.isRegularFile(path)) {
            reportNonRegularExplicitPath(path, subjectName, ctx)
            return
        }
        val displayName = pathDisplayName(path, subjectName)
        val label = if ((nameCounts[displayName] ?: 0) > 1) canonical.toString().replace('\\', '/') else displayName
        enqueueExplicitFile(canonical, path, label, seenCanonicalFiles, archives, looseClasses)
    }

    fun walkDirectoryInto(
        dirAbs: Path,
        locationPrefix: String?,
        seenCanonicalFiles: MutableSet<Path>?,
        archives: MutableList<Pair<String, Path>>,
        looseClasses: MutableList<Pair<String, Path>>,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        Files.walkFileTree(
            dirAbs,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    val rel = dirAbs.relativize(file).toString().replace('\\', '/')
                    if (!hasArchiveExtension(rel) && !hasClassExtension(rel)) return FileVisitResult.CONTINUE
                    val label = if (locationPrefix != null) "$locationPrefix/$rel" else rel
                    if (seenCanonicalFiles == null || seenCanonicalFiles.add(canonicalPathOrSelf(file))) {
                        recordDirectoryEntry(label, file, attrs, archives, looseClasses, ctx)
                    }
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(
                    file: Path,
                    exc: IOException,
                ): FileVisitResult {
                    val rel = dirAbs.relativize(file).toString().replace('\\', '/')
                    val label = if (locationPrefix != null) "$locationPrefix/$rel" else rel
                    ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(label, "Unreadable path during directory scan: ${exc.javaClass.simpleName}"))
                    return FileVisitResult.CONTINUE
                }
            },
        )
    }

    fun hasArchiveExtension(name: String): Boolean = name.endsWith(".jar", ignoreCase = true) || name.endsWith(".war", ignoreCase = true)

    fun hasClassExtension(name: String): Boolean = name.endsWith(".class", ignoreCase = true)

    fun canonicalPathOrSelf(path: Path): Path =
        try {
            path.toRealPath()
        } catch (_: IOException) {
            path
        }

    fun pathDisplayName(
        path: Path,
        subjectName: String,
    ): String = path.fileName?.toString()?.takeIf { it.isNotEmpty() } ?: path.toString().ifEmpty { subjectName }

    private fun reportNonRegularExplicitPath(
        path: Path,
        subjectName: String,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        val reason =
            if (Files.isSymbolicLink(path)) {
                "Broken or non-regular symlink in scan path list"
            } else {
                "Non-regular path in scan path list"
            }
        ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(pathDisplayName(path, subjectName), reason))
    }

    private fun enqueueExplicitFile(
        canonical: Path,
        path: Path,
        label: String,
        seenCanonicalFiles: MutableSet<Path>,
        archives: MutableList<Pair<String, Path>>,
        looseClasses: MutableList<Pair<String, Path>>,
    ) {
        val canonicalName = canonical.fileName?.toString().orEmpty()
        val isArchive = hasArchiveExtension(label) || hasArchiveExtension(canonicalName)
        val isClass = !isArchive && (hasClassExtension(label) || hasClassExtension(canonicalName))
        if ((isArchive || isClass) && seenCanonicalFiles.add(canonical)) {
            if (isArchive) archives.add(label to path) else looseClasses.add(label to path)
        }
    }

    private fun hasRecognizedExtension(path: Path): Boolean {
        val name = path.fileName?.toString() ?: return false
        return hasArchiveExtension(name) || hasClassExtension(name)
    }

    private fun recordDirectoryEntry(
        rel: String,
        file: Path,
        attrs: BasicFileAttributes,
        archives: MutableList<Pair<String, Path>>,
        looseClasses: MutableList<Pair<String, Path>>,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        val isArchive = hasArchiveExtension(rel)
        val isClass = hasClassExtension(rel)
        if (!isArchive && !isClass) return
        when {
            attrs.isRegularFile -> {
                if (isArchive) archives.add(rel to file) else looseClasses.add(rel to file)
            }
            attrs.isSymbolicLink -> {
                if (Files.isRegularFile(file)) {
                    if (isArchive) archives.add(rel to file) else looseClasses.add(rel to file)
                } else {
                    ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(rel, "Broken or non-regular symlink in scan directory"))
                }
            }
        }
    }
}
