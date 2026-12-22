package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Offline, fail-closed resolver for external GraalVM Reachability Metadata Repository mirrors
 * (`metadata/index.json` or unpacked release `index.json`) and flat overlay directories.
 */
internal object OfflineMetadataRepoResolver {
    const val CAPABILITY_SUMMARY_FILENAME: String = "capability-summary.json"

    val supportedFilenames: Set<String> =
        setOf(
            "reachability-metadata.json",
            "reflect-config.json",
            "jni-config.json",
            "proxy-config.json",
        )

    data class MetadataDocument(
        val sourceLabel: String,
        val filename: String,
        val content: String,
        val defaultModule: String? = null,
    )

    data class CapabilitySummaryDocument(
        val sourceLabel: String,
        val defaultModule: String?,
        val content: String,
    )

    fun resolve(
        universe: ClasspathUniverse,
        metadataRepos: List<Path>,
    ): List<MetadataDocument> = resolveForFilenames(universe, metadataRepos, supportedFilenames)

    fun resolveCapabilitySummaries(
        universe: ClasspathUniverse,
        metadataRepos: List<Path>,
    ): List<CapabilitySummaryDocument> =
        resolveForFilenames(universe, metadataRepos, setOf(CAPABILITY_SUMMARY_FILENAME)).map { doc ->
            CapabilitySummaryDocument(doc.sourceLabel, doc.defaultModule, doc.content)
        }

    private fun resolveForFilenames(
        universe: ClasspathUniverse,
        metadataRepos: List<Path>,
        targetFilenames: Set<String>,
    ): List<MetadataDocument> {
        if (metadataRepos.isEmpty()) {
            return emptyList()
        }
        val artifactIndex = ClasspathCoordinateIndex.build(universe)
        val documents = mutableListOf<MetadataDocument>()
        for (repo in metadataRepos) {
            resolveSingleRepo(repo, artifactIndex, targetFilenames, documents)
        }
        return documents
    }

    private fun resolveSingleRepo(
        repo: Path,
        artifactIndex: ClasspathCoordinateIndex.ArtifactIndex,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        if (!Files.isDirectory(repo)) {
            throw MetadataCatalogIndex.invalidRepo("Metadata repository path is missing or not a directory: $repo")
        }
        val repoRoot = repo.toRealPath()
        val gitCatalog = repo.resolve("metadata/index.json")
        val releaseCatalog = repo.resolve("index.json")
        when {
            Files.exists(gitCatalog, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(gitCatalog) ->
                resolveCatalogRepo(repoRoot, repo.resolve("metadata"), gitCatalog, artifactIndex, targetFilenames, out)
            Files.exists(releaseCatalog, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(releaseCatalog) ->
                resolveCatalogRepo(repoRoot, repo, releaseCatalog, artifactIndex, targetFilenames, out)
            else -> collectFlatOverlay(repo, repoRoot, targetFilenames, out)
        }
    }

    private fun resolveCatalogRepo(
        repoRoot: Path,
        catalogRoot: Path,
        indexFile: Path,
        artifactIndex: ClasspathCoordinateIndex.ArtifactIndex,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        val safeIndex = resolveContained(repoRoot, indexFile, indexFile.toString())
        val entries = MetadataCatalogIndex.parseCatalogIndex(safeIndex)
        val resolvedCoords = ClasspathCoordinateIndex.enrichWithGradleJarCoords(entries.map { it.module }, artifactIndex)
        val byModule = entries.groupBy { it.module }
        val matched = MetadataCatalogIndex.expandCatalogClosure(resolvedCoords.keys, byModule)
        val safeCatalogRoot = resolveContained(repoRoot, catalogRoot, catalogRoot.toString())
        for (entry in matched) {
            val moduleDir = resolveContained(repoRoot, safeCatalogRoot.resolve(entry.directory), entry.directory)
            if (!Files.isDirectory(moduleDir, LinkOption.NOFOLLOW_LINKS)) {
                continue
            }
            val versions = resolvedCoords[entry.module].orEmpty()
            collectModuleMetadata(repoRoot, moduleDir, entry.module, versions, targetFilenames, out)
        }
    }

    private fun collectModuleMetadata(
        repoRoot: Path,
        moduleDir: Path,
        defaultModule: String,
        artifactVersions: Set<String>,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        val moduleIndex = moduleDir.resolve("index.json")
        if (!Files.exists(moduleIndex, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(moduleIndex)) {
            readMetadataFilesInDir(repoRoot, moduleDir, defaultModule, targetFilenames, out)
            return
        }
        val safeModuleIndex = resolveContained(repoRoot, moduleIndex, moduleIndex.toString())
        val versionEntries = MetadataCatalogIndex.parseVersionIndex(safeModuleIndex)
        if (versionEntries.isEmpty()) {
            return
        }
        val selectedDirs = LinkedHashSet<String>()
        if (artifactVersions.isEmpty()) {
            MetadataCatalogIndex.selectVersionDir(versionEntries, null)?.let(selectedDirs::add)
        } else {
            for (ver in artifactVersions.sorted()) {
                MetadataCatalogIndex.selectVersionDir(versionEntries, ver)?.let(selectedDirs::add)
            }
        }
        for (dirName in selectedDirs) {
            val versionDir = resolveContained(repoRoot, moduleDir.resolve(dirName), dirName)
            if (Files.isDirectory(versionDir, LinkOption.NOFOLLOW_LINKS)) {
                readMetadataFilesInDir(repoRoot, versionDir, defaultModule, targetFilenames, out)
            }
        }
    }

    private fun readMetadataFilesInDir(
        repoRoot: Path,
        dir: Path,
        defaultModule: String,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        val candidates =
            Files.list(dir).use { stream ->
                stream.toList().sortedBy { it.fileName.toString() }
            }
        for (candidate in candidates) {
            val name = candidate.fileName.toString()
            if (name in targetFilenames) {
                val safeFile = resolveContained(repoRoot, candidate, name)
                if (Files.isRegularFile(safeFile, LinkOption.NOFOLLOW_LINKS)) {
                    val label = repoRoot.relativize(safeFile).invariantSeparatorsPathString
                    out.add(MetadataDocument(label, name, Files.readString(safeFile, StandardCharsets.UTF_8), defaultModule))
                }
            }
        }
    }

    private fun collectFlatOverlay(
        repo: Path,
        repoRoot: Path,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        val discovered =
            Files.walk(repo).use { stream ->
                stream.toList()
            }
        val files = mutableListOf<Pair<String, Path>>()
        for (path in discovered) {
            if (Files.isSymbolicLink(path)) {
                val _ = resolveContained(repoRoot, path, path.toString())
                continue
            }
            if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                val name = path.fileName.toString()
                if (name in targetFilenames) {
                    val safeFile = resolveContained(repoRoot, path, path.toString())
                    val rel = repoRoot.relativize(safeFile).invariantSeparatorsPathString
                    files.add(rel to safeFile)
                }
            }
        }
        files.sortBy { it.first }
        for ((rel, safeFile) in files) {
            out.add(MetadataDocument(rel, safeFile.fileName.toString(), Files.readString(safeFile, StandardCharsets.UTF_8)))
        }
    }

    private fun resolveContained(
        repoRoot: Path,
        candidate: Path,
        label: String,
    ): Path {
        val normalized = candidate.toAbsolutePath().normalize()
        val realPath =
            if (Files.exists(candidate, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(candidate)) {
                try {
                    candidate.toRealPath()
                } catch (ex: IOException) {
                    throw MetadataCatalogIndex.invalidRepo("Unresolvable metadata path '$label': ${ex.message.orEmpty()}", ex)
                }
            } else {
                normalized
            }
        if (!realPath.startsWith(repoRoot)) {
            throw MetadataCatalogIndex.invalidRepo("Metadata path '$label' escapes repository root '$repoRoot'")
        }
        return realPath
    }
}
