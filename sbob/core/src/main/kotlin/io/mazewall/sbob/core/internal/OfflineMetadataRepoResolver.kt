package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.Properties
import java.util.TreeMap
import java.util.TreeSet
import java.util.jar.Manifest
import java.util.regex.PatternSyntaxException
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Offline, fail-closed resolver for external GraalVM Reachability Metadata Repository mirrors
 * (`metadata/index.json` or unpacked release `index.json`) and flat overlay directories.
 */
internal object OfflineMetadataRepoResolver {
    private const val MIN_TWO_SEGMENT_GROUP_PARTS = 3
    private val json = Json { ignoreUnknownKeys = true }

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

    private data class UniverseArtifactIndex(
        val mavenCoords: Map<String, Set<String>>,
        val libraryJarNames: Set<String>,
        val manifestModuleNames: Set<String>,
        val libraryClassNames: Set<String>,
    )

    private data class CatalogEntry(
        val directory: String,
        val module: String,
        val requires: List<String>,
    )

    private data class VersionEntry(
        val metadataVersion: String,
        val testedVersions: List<String>,
        val defaultFor: String?,
        val latest: Boolean,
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
        val artifactIndex =
            UniverseArtifactIndex(
                mavenCoords = collectMavenCoordinates(universe),
                libraryJarNames = (universe as? SnapshotUniverse)?.libraryJarNames.orEmpty(),
                manifestModuleNames = collectManifestModuleNames(universe),
                libraryClassNames = universe.libraryClassNames,
            )
        val documents = mutableListOf<MetadataDocument>()
        for (repo in metadataRepos) {
            resolveSingleRepo(repo, artifactIndex, targetFilenames, documents)
        }
        return documents
    }

    private fun resolveSingleRepo(
        repo: Path,
        artifactIndex: UniverseArtifactIndex,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        if (!Files.isDirectory(repo)) {
            throw invalidRepo("Metadata repository path is missing or not a directory: $repo")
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
        artifactIndex: UniverseArtifactIndex,
        targetFilenames: Set<String>,
        out: MutableList<MetadataDocument>,
    ) {
        val safeIndex = resolveContained(repoRoot, indexFile, indexFile.toString())
        val entries = parseCatalogIndex(safeIndex)
        val resolvedCoords = enrichWithGradleJarCoords(entries, artifactIndex)
        val byModule = entries.groupBy { it.module }
        val matched = expandCatalogClosure(resolvedCoords.keys, byModule)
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

    private fun expandCatalogClosure(
        seedModules: Set<String>,
        byModule: Map<String, List<CatalogEntry>>,
    ): List<CatalogEntry> {
        val queue = ArrayDeque<String>()
        val visited = TreeSet<String>()
        for (module in seedModules.sorted()) {
            if (module in byModule && visited.add(module)) {
                queue.add(module)
            }
        }
        val matched = TreeMap<String, CatalogEntry>()
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            for (entry in byModule[current].orEmpty()) {
                matched.putIfAbsent("${entry.module}|${entry.directory}", entry)
                for (req in entry.requires) {
                    if (req in byModule && visited.add(req)) {
                        queue.add(req)
                    }
                }
            }
        }
        return matched.values.toList()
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
        val versionEntries = parseVersionIndex(safeModuleIndex)
        if (versionEntries.isEmpty()) {
            return
        }
        val selectedDirs = LinkedHashSet<String>()
        if (artifactVersions.isEmpty()) {
            selectVersionDir(versionEntries, null)?.let(selectedDirs::add)
        } else {
            for (ver in artifactVersions.sorted()) {
                selectVersionDir(versionEntries, ver)?.let(selectedDirs::add)
            }
        }
        for (dirName in selectedDirs) {
            val versionDir = resolveContained(repoRoot, moduleDir.resolve(dirName), dirName)
            if (Files.isDirectory(versionDir, LinkOption.NOFOLLOW_LINKS)) {
                readMetadataFilesInDir(repoRoot, versionDir, defaultModule, targetFilenames, out)
            }
        }
    }

    private fun selectVersionDir(
        entries: List<VersionEntry>,
        artifactVersion: String?,
    ): String? {
        if (artifactVersion != null) {
            entries.firstOrNull { artifactVersion in it.testedVersions }?.let { return it.metadataVersion }
            entries.firstOrNull { matchesDefaultFor(it.defaultFor, artifactVersion) }?.let { return it.metadataVersion }
        }
        return (entries.firstOrNull { it.latest } ?: entries.lastOrNull())?.metadataVersion
    }

    private fun matchesDefaultFor(
        pattern: String?,
        version: String,
    ): Boolean {
        if (pattern.isNullOrBlank()) {
            return false
        }
        return try {
            Regex(pattern).matches(version)
        } catch (ex: PatternSyntaxException) {
            throw invalidRepo("Invalid default-for regex '$pattern' in metadata repository index", ex)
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
                    throw invalidRepo("Unresolvable metadata path '$label': ${ex.message.orEmpty()}", ex)
                }
            } else {
                normalized
            }
        if (!realPath.startsWith(repoRoot)) {
            throw invalidRepo("Metadata path '$label' escapes repository root '$repoRoot'")
        }
        return realPath
    }

    private fun parseCatalogIndex(indexFile: Path): List<CatalogEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapNotNull { elem ->
            val obj = elem as? JsonObject ?: return@mapNotNull null
            val directory = obj.stringField("directory") ?: return@mapNotNull null
            val module = obj.stringField("module") ?: return@mapNotNull null
            val requires =
                (obj["requires"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
                    .orEmpty()
            CatalogEntry(directory, module, requires)
        }
    }

    private fun parseVersionIndex(indexFile: Path): List<VersionEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapNotNull { elem ->
            val obj = elem as? JsonObject ?: return@mapNotNull null
            val metadataVersion = obj.stringField("metadata-version") ?: return@mapNotNull null
            val tested =
                (obj["tested-versions"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
                    .orEmpty()
            val defaultFor = obj.stringField("default-for")
            val latest = (obj["latest"] as? JsonPrimitive)?.booleanOrNull == true
            VersionEntry(metadataVersion, tested, defaultFor, latest)
        }
    }

    private fun parseJsonArray(indexFile: Path): JsonArray {
        val raw = Files.readString(indexFile, StandardCharsets.UTF_8)
        val root =
            try {
                json.parseToJsonElement(raw)
            } catch (ex: SerializationException) {
                failInvalidJson(indexFile, ex)
            } catch (ex: IllegalArgumentException) {
                failInvalidJson(indexFile, ex)
            }
        return root as? JsonArray
            ?: throw invalidRepo("Expected JSON array in metadata index $indexFile")
    }

    private fun failInvalidJson(
        indexFile: Path,
        ex: Exception,
    ): Nothing = throw invalidRepo("Invalid JSON in metadata index $indexFile: ${ex.message.orEmpty()}", ex)

    private fun JsonObject.stringField(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty)

    private fun collectMavenCoordinates(universe: ClasspathUniverse): Map<String, Set<String>> {
        val coords = TreeMap<String, MutableSet<String>>()
        for (path in universe.listResources("META-INF/maven/")) {
            if (!path.endsWith("/pom.properties")) {
                continue
            }
            for (raw in universe.readAllResources(path)) {
                parsePomProperties(raw)?.let { (coord, version) ->
                    coords.computeIfAbsent(coord) { TreeSet() }.add(version)
                }
            }
        }
        return coords
    }

    internal fun parsePomProperties(rawBytes: ByteArray): Pair<String, String>? {
        val props = Properties()
        val loaded =
            try {
                ByteArrayInputStream(rawBytes).use(props::load)
                true
            } catch (_: IOException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        if (!loaded) {
            return null
        }
        val groupId = props.getProperty("groupId")?.trim()?.takeIf(String::isNotEmpty)
        val artifactId = props.getProperty("artifactId")?.trim()?.takeIf(String::isNotEmpty)
        val version = props.getProperty("version")?.trim()?.takeIf(String::isNotEmpty)
        return if (groupId != null && artifactId != null && version != null) {
            "$groupId:$artifactId" to version
        } else {
            null
        }
    }

    private fun enrichWithGradleJarCoords(
        entries: List<CatalogEntry>,
        artifactIndex: UniverseArtifactIndex,
    ): Map<String, Set<String>> {
        val resolved = TreeMap<String, MutableSet<String>>()
        for ((coord, versions) in artifactIndex.mavenCoords) {
            resolved[coord] = TreeSet(versions)
        }
        if (artifactIndex.libraryJarNames.isEmpty()) {
            return resolved
        }
        for (entry in entries) {
            if (entry.module in resolved) {
                continue
            }
            val sep = entry.module.indexOf(':')
            if (sep <= 0 || sep == entry.module.lastIndex) {
                continue
            }
            val groupId = entry.module.substring(0, sep)
            val artifactId = entry.module.substring(sep + 1)
            val versions = findVersionsByJarName(artifactId, artifactIndex.libraryJarNames)
            if (versions.isNotEmpty() && groupCorroborated(groupId, artifactIndex)) {
                resolved[entry.module] = versions.toSortedSet()
            }
        }
        return resolved
    }

    private fun findVersionsByJarName(
        artifactId: String,
        libraryJarNames: Set<String>,
    ): Set<String> {
        val prefix = "$artifactId-"
        val versions = TreeSet<String>()
        for (jarName in libraryJarNames) {
            if (jarName.startsWith(prefix) && jarName.endsWith(".jar")) {
                val ver = jarName.removePrefix(prefix).removeSuffix(".jar")
                if (ver.isNotEmpty() && ver[0] in '0'..'9') {
                    versions.add(ver)
                }
            }
        }
        return versions
    }

    private fun groupCorroborated(
        groupId: String,
        artifactIndex: UniverseArtifactIndex,
    ): Boolean {
        val manifestMatch = artifactIndex.manifestModuleNames.any { it == groupId || it.startsWith("$groupId.") }
        if (manifestMatch) {
            return true
        }
        val fullPrefix = groupId.replace('.', '/') + "/"
        if (artifactIndex.libraryClassNames.any { it.startsWith(fullPrefix) }) {
            return true
        }
        val segments = groupId.split('.')
        val twoSegPrefix = if (segments.size >= MIN_TWO_SEGMENT_GROUP_PARTS) "${segments[0]}/${segments[1]}/" else null
        return twoSegPrefix != null && artifactIndex.libraryClassNames.any { it.startsWith(twoSegPrefix) }
    }

    private fun collectManifestModuleNames(universe: ClasspathUniverse): Set<String> {
        val names = TreeSet<String>()
        for (raw in universe.readAllResources("META-INF/MANIFEST.MF")) {
            extractManifestModuleNames(raw, names)
        }
        return names
    }

    internal fun extractManifestModuleNames(
        raw: ByteArray,
        names: MutableSet<String>,
    ) {
        val attrs =
            try {
                ByteArrayInputStream(raw).use(::Manifest).mainAttributes
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        attrs
            .getValue("Automatic-Module-Name")
            ?.trim()
            ?.takeIf(String::isNotEmpty)
            ?.let(names::add)
        attrs
            .getValue("Bundle-SymbolicName")
            ?.substringBefore(';')
            ?.trim()
            ?.takeIf(String::isNotEmpty)
            ?.let(names::add)
    }

    private fun invalidRepo(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
