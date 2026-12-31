package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.LibraryJarOrigin
import dev.mazewall.sbob.core.SnapshotUniverse
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.Properties
import java.util.TreeMap
import java.util.TreeSet
import java.util.jar.Manifest

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Discovers Maven/Gradle coordinates and JPMS/OSGi module names from a [ClasspathUniverse]
 * so offline metadata repositories can be matched without network access.
 */
internal object ClasspathCoordinateIndex {
    internal data class ArtifactIndex(
        val mavenCoords: Map<String, Set<String>>,
        val libraryJarNames: Set<String>,
        val manifestModuleNames: Set<String>,
        val libraryClassNames: Set<String>,
        val libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    )

    internal fun build(universe: ClasspathUniverse): ArtifactIndex {
        val snapshot = universe as? SnapshotUniverse
        return ArtifactIndex(
            mavenCoords = collectMavenCoordinates(universe),
            libraryJarNames = snapshot?.libraryJarNames.orEmpty(),
            manifestModuleNames = collectManifestModuleNames(universe),
            libraryClassNames = universe.libraryClassNames,
            libraryOriginsByJar = snapshot?.libraryOriginsByJar.orEmpty(),
        )
    }

    internal fun enrichWithGradleJarCoords(
        modules: Iterable<String>,
        artifactIndex: ArtifactIndex,
    ): Map<String, Set<String>> {
        val resolved = TreeMap<String, MutableSet<String>>()
        for ((coord, versions) in artifactIndex.mavenCoords) {
            resolved[coord] = TreeSet(versions)
        }
        if (artifactIndex.libraryJarNames.isEmpty()) {
            return resolved
        }
        for (module in modules) {
            if (module in resolved) {
                continue
            }
            val sep = module.indexOf(':')
            if (sep <= 0 || sep == module.lastIndex) {
                continue
            }
            val groupId = module.substring(0, sep)
            val artifactId = module.substring(sep + 1)
            val matchedVersions = findCorroboratedVersions(groupId, artifactId, artifactIndex)
            if (matchedVersions.isNotEmpty()) {
                resolved[module] = matchedVersions
            }
        }
        return resolved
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

    internal fun parsePomXmlCoordinate(
        entryPath: String,
        rawBytes: ByteArray,
    ): Pair<String, String>? {
        val middle =
            if (entryPath.startsWith("META-INF/maven/") && entryPath.endsWith("/pom.xml")) {
                entryPath.removePrefix("META-INF/maven/").removeSuffix("/pom.xml")
            } else {
                ""
            }
        val parts = middle.split('/')
        if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank()) {
            return null
        }
        val version = extractPomXmlVersion(String(rawBytes, Charsets.UTF_8)) ?: return null
        return "${parts[0]}:${parts[1]}" to version
    }

    private fun extractPomXmlVersion(rawXml: String): String? {
        val withoutComments = XML_COMMENT_REGEX.replace(rawXml, "")
        val directXml = XML_NESTED_SECTIONS_REGEX.replace(withoutComments, "")
        val rawDirectVersion =
            XML_DIRECT_VERSION_REGEX
                .find(directXml)
                ?.groupValues
                ?.getOrNull(1)
                ?.trim()
                ?.takeIf(String::isNotEmpty)
        if (rawDirectVersion != null) {
            return rawDirectVersion.takeIf { !it.contains("\${") }
        }
        val parentVersion =
            XML_PARENT_REGEX
                .find(withoutComments)
                ?.groupValues
                ?.getOrNull(1)
                ?.let { parentBody ->
                    XML_VERSION_REGEX
                        .find(parentBody)
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.trim()
                }
        return parentVersion?.takeIf { it.isNotEmpty() && !it.contains("\${") }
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

    private fun collectMavenCoordinates(universe: ClasspathUniverse): Map<String, Set<String>> {
        val coords = TreeMap<String, MutableSet<String>>()
        for (path in universe.listResources("META-INF/maven/")) {
            when {
                path.endsWith("/pom.properties") ->
                    for (raw in universe.readAllResources(path)) {
                        parsePomProperties(raw)?.let { (coord, version) ->
                            coords.computeIfAbsent(coord) { TreeSet() }.add(version)
                        }
                    }
                path.endsWith("/pom.xml") ->
                    for (raw in universe.readAllResources(path)) {
                        parsePomXmlCoordinate(path, raw)?.let { (coord, version) ->
                            coords.computeIfAbsent(coord) { TreeSet() }.add(version)
                        }
                    }
            }
        }
        return coords
    }

    private val XML_COMMENT_REGEX = Regex("""<!--[\s\S]*?-->""")
    private val XML_NESTED_SECTIONS_REGEX =
        Regex(
            "<(parent|dependencies|dependencyManagement|build|profiles|properties|" +
                "reporting|prerequisites|distributionManagement)\\b[^>]*>[\\s\\S]*?</\\1>",
        )
    private val XML_PARENT_REGEX = Regex("""<parent\b[^>]*>([\s\S]*?)</parent>""")
    private val XML_VERSION_REGEX = Regex("""<version>\s*([^<$\s]+)\s*</version>""")
    private val XML_DIRECT_VERSION_REGEX = Regex("""<version>\s*([^<\s]+)\s*</version>""")

    private fun findCorroboratedVersions(
        groupId: String,
        artifactId: String,
        artifactIndex: ArtifactIndex,
    ): TreeSet<String> {
        val prefix = "$artifactId-"
        val versions = TreeSet<String>()
        for (jarName in artifactIndex.libraryJarNames) {
            if (!jarName.startsWith(prefix) || !jarName.endsWith(".jar")) continue
            val ver = jarName.removePrefix(prefix).removeSuffix(".jar")
            if (ver.isEmpty() || ver[0] !in '0'..'9') continue
            val origin = artifactIndex.libraryOriginsByJar[jarName]
            val corroborated =
                if (origin != null) {
                    groupCorroboratedInOrigin(groupId, origin)
                } else {
                    groupCorroboratedGlobal(groupId, artifactIndex)
                }
            if (corroborated) {
                versions.add(ver)
            }
        }
        return versions
    }

    private fun groupCorroboratedInOrigin(
        groupId: String,
        origin: LibraryJarOrigin,
    ): Boolean {
        if (origin.manifestModuleNames.any { it == groupId || it.startsWith("$groupId.") }) {
            return true
        }
        val fullPrefix = groupId.replace('.', '/') + "/"
        return origin.classNames.any { it.startsWith(fullPrefix) }
    }

    private fun groupCorroboratedGlobal(
        groupId: String,
        artifactIndex: ArtifactIndex,
    ): Boolean {
        if (artifactIndex.manifestModuleNames.any { it == groupId || it.startsWith("$groupId.") }) {
            return true
        }
        val fullPrefix = groupId.replace('.', '/') + "/"
        return artifactIndex.libraryClassNames.any { it.startsWith(fullPrefix) }
    }

    private fun collectManifestModuleNames(universe: ClasspathUniverse): Set<String> {
        val names = TreeSet<String>()
        for (raw in universe.readAllResources("META-INF/MANIFEST.MF")) {
            extractManifestModuleNames(raw, names)
        }
        return names
    }
}
