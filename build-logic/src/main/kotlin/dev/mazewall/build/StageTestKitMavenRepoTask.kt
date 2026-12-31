package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedComponentResult
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/** Stages verified Gradle module cache entries into a local offline Maven repository for TestKit. */
@DisableCachingByDefault(because = "Stages local hardlinks/copies from GRADLE_USER_HOME into an offline Maven repository")
abstract class StageTestKitMavenRepoTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val resolvedArtifacts: ConfigurableFileCollection

    @get:Input
    abstract val coordinates: SetProperty<String>

    @get:Internal
    abstract val gradleUserHomeDir: DirectoryProperty

    @get:OutputDirectory
    abstract val outputRepoDir: DirectoryProperty

    @get:OutputFile
    abstract val manifestFile: RegularFileProperty

    init {
        outputs.cacheIf { false }
    }

    @TaskAction
    fun stage() {
        val files21 = gradleUserHomeDir
            .get()
            .asFile
            .toPath()
            .resolve("caches/modules-2/files-2.1")
        stageRepository(
            files21 = files21,
            requestedCoordinates = coordinates.get(),
            targetRoot = outputRepoDir.get().asFile.toPath(),
            manifest = manifestFile.get().asFile.toPath(),
        )
    }

    companion object {
        private val MODULE_REDIRECT_REGEX =
            Regex(""""url"\s*:\s*"\.\./\.\./([^/"]+)/([^/"]+)/[^"]+\.module"""")
        private val PROPERTY_REF_REGEX = Regex("""\$\{([^}]+)}""")

        fun extractCoordinates(root: ResolvedComponentResult): Set<String> {
            val result = sortedSetOf<String>()
            val visited = mutableSetOf<Any>()
            val queue = ArrayDeque<ResolvedComponentResult>()
            queue.add(root)
            visited.add(root.id)
            while (queue.isNotEmpty()) {
                val component = queue.removeFirst()
                val componentId = component.id
                if (componentId is ModuleComponentIdentifier) {
                    result.add("${componentId.group}:${componentId.module}:${componentId.version}")
                }
                for (dep in component.dependencies) {
                    if (dep is ResolvedDependencyResult) {
                        val selected = dep.selected
                        if (visited.add(selected.id)) {
                            queue.add(selected)
                        }
                    }
                }
            }
            return result
        }

        internal fun stageRepository(
            files21: Path,
            requestedCoordinates: Set<String>,
            targetRoot: Path,
            manifest: Path,
        ) {
            require(Files.isDirectory(files21)) { "Missing Gradle module cache directory: $files21" }
            require(requestedCoordinates.isNotEmpty()) { "At least one Maven coordinate is required" }

            deleteRecursively(targetRoot)
            Files.createDirectories(targetRoot)

            val queue = ArrayDeque<String>(requestedCoordinates.sorted())
            val queuedOrVisited = requestedCoordinates.toMutableSet()
            val missingRequested = sortedSetOf<String>()
            val stagedEntries = sortedSetOf<String>()

            while (queue.isNotEmpty()) {
                val coordinate = queue.removeFirst()
                val parts = coordinate.split(':')
                require(parts.size == 3 && parts.all(String::isNotBlank)) {
                    "Expected group:module:version coordinate, got: $coordinate"
                }
                val (group, module, version) = parts
                val coordDir = files21.resolve(group).resolve(module).resolve(version)
                if (!Files.isDirectory(coordDir)) {
                    if (coordinate in requestedCoordinates) {
                        missingRequested.add(coordinate)
                    }
                    continue
                }

                val selectedByName = selectStageableFiles(coordDir)
                if (selectedByName.isEmpty()) {
                    if (coordinate in requestedCoordinates) {
                        missingRequested.add(coordinate)
                    }
                    continue
                }

                val destDir = targetRoot.resolve(group.replace('.', '/')).resolve(module).resolve(version)
                Files.createDirectories(destDir)
                for ((fileName, sourceFile) in selectedByName) {
                    val destFile = destDir.resolve(fileName)
                    linkOrCopy(sourceFile, destFile)
                    stagedEntries.add("$group/$module/$version/$fileName:${Files.size(sourceFile)}")
                    for (parentOrRedirect in discoverRelatedCoordinates(group, fileName, sourceFile)) {
                        if (queuedOrVisited.add(parentOrRedirect)) {
                            queue.add(parentOrRedirect)
                        }
                    }
                }
            }

            check(missingRequested.isEmpty()) {
                "Missing Gradle module cache entries for requested coordinates: ${missingRequested.joinToString()}"
            }
            check(stagedEntries.isNotEmpty()) {
                "No artifacts were staged from $files21 for ${requestedCoordinates.size} coordinates"
            }

            Files.createDirectories(manifest.parent)
            Files.writeString(manifest, stagedEntries.joinToString("\n", postfix = "\n"))
        }

        private fun selectStageableFiles(coordDir: Path): Map<String, Path> {
            val selected = linkedMapOf<String, Path>()
            Files.walk(coordDir, 2).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) }
                    .sorted()
                    .forEach { file ->
                        val name = file.fileName.toString()
                        if (isStageableArtifact(name)) {
                            val existing = selected[name]
                            if (existing == null || isNewer(file, existing)) {
                                selected[name] = file
                            }
                        }
                    }
            }
            return selected
        }

        private fun isStageableArtifact(fileName: String): Boolean {
            if (fileName.endsWith("-sources.jar") ||
                fileName.endsWith("-javadoc.jar") ||
                fileName.endsWith("-tests.jar")
            ) {
                return false
            }
            return fileName.endsWith(".jar") || fileName.endsWith(".pom") || fileName.endsWith(".module")
        }

        private fun isNewer(
            candidate: Path,
            current: Path,
        ): Boolean {
            val candidateTime = Files.getLastModifiedTime(candidate)
            val currentTime = Files.getLastModifiedTime(current)
            val cmp = candidateTime.compareTo(currentTime)
            return cmp > 0 || (cmp == 0 && candidate.toString() > current.toString())
        }

        private fun linkOrCopy(
            source: Path,
            target: Path,
        ) {
            Files.deleteIfExists(target)
            try {
                Files.createLink(target, source)
            } catch (_: UnsupportedOperationException) {
                Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: IOException) {
                Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING)
            }
        }

        private fun discoverRelatedCoordinates(
            group: String,
            fileName: String,
            file: Path,
        ): List<String> {
            if (fileName.endsWith(".module")) {
                val content = Files.readString(file)
                return MODULE_REDIRECT_REGEX
                    .findAll(content)
                    .map { match -> "$group:${match.groupValues[1]}:${match.groupValues[2]}" }
                    .toList()
            }
            if (fileName.endsWith(".pom")) {
                return discoverPomCoordinates(file)
            }
            return emptyList()
        }

        private fun discoverPomCoordinates(file: Path): List<String> {
            val root =
                Files.newInputStream(file).use { input ->
                    safeDocumentBuilderFactory().newDocumentBuilder().parse(input).documentElement
                }
            val coordinates = mutableListOf<String>()
            val parentEl = directChildElements(root, "parent").firstOrNull()
            val parentGroup = parentEl?.let { childText(it, "groupId") }
            val parentArtifact = parentEl?.let { childText(it, "artifactId") }
            val parentVersion = parentEl?.let { childText(it, "version") }
            if (parentGroup != null && parentArtifact != null && parentVersion != null) {
                coordinates.add("$parentGroup:$parentArtifact:$parentVersion")
            }

            val props = buildPomProperties(root, parentGroup, parentVersion)
            for (dm in directChildElements(root, "dependencyManagement")) {
                for (deps in directChildElements(dm, "dependencies")) {
                    for (dep in directChildElements(deps, "dependency")) {
                        extractImportedBomCoordinate(dep, props)?.let(coordinates::add)
                    }
                }
            }
            return coordinates
        }

        private fun buildPomProperties(
            root: Element,
            parentGroup: String?,
            parentVersion: String?,
        ): Map<String, String> {
            val props = linkedMapOf<String, String>()
            for (propsEl in directChildElements(root, "properties")) {
                for (entry in directChildElements(propsEl)) {
                    props[entry.tagName] = entry.textContent.trim()
                }
            }
            val projectGroup = childText(root, "groupId") ?: parentGroup
            val projectVersion = childText(root, "version") ?: parentVersion
            projectGroup?.let {
                props["project.groupId"] = it
                props["pom.groupId"] = it
            }
            projectVersion?.let {
                props["project.version"] = it
                props["pom.version"] = it
            }
            parentGroup?.let { props["project.parent.groupId"] = it }
            parentVersion?.let { props["project.parent.version"] = it }
            return props
        }

        private fun extractImportedBomCoordinate(
            dep: Element,
            props: Map<String, String>,
        ): String? {
            if (childText(dep, "scope") != "import") return null
            val depType = childText(dep, "type")
            if (depType != null && depType != "pom") return null
            val g = childText(dep, "groupId")?.let { resolvePlaceholders(it, props) } ?: return null
            val a = childText(dep, "artifactId")?.let { resolvePlaceholders(it, props) } ?: return null
            val v = childText(dep, "version")?.let { resolvePlaceholders(it, props) } ?: return null
            if (g.isBlank() || a.isBlank() || v.isBlank()) return null
            if ("\${" in g || "\${" in a || "\${" in v) return null
            return "$g:$a:$v"
        }

        private fun resolvePlaceholders(
            raw: String,
            props: Map<String, String>,
        ): String {
            var current = raw
            repeat(3) {
                val updated =
                    PROPERTY_REF_REGEX.replace(current) { match ->
                        props[match.groupValues[1]] ?: match.value
                    }
                if (updated == current) return current
                current = updated
            }
            return current
        }

        private fun directChildElements(
            parent: Element,
            tagName: String? = null,
        ): List<Element> {
            val children = parent.childNodes
            val result = mutableListOf<Element>()
            for (i in 0 until children.length) {
                val node = children.item(i)
                if (node.nodeType == Node.ELEMENT_NODE && node is Element) {
                    if (tagName == null || node.tagName == tagName) {
                        result.add(node)
                    }
                }
            }
            return result
        }

        private fun childText(
            parent: Element,
            tagName: String,
        ): String? =
            directChildElements(parent, tagName)
            .firstOrNull()
            ?.textContent
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

        private fun safeDocumentBuilderFactory(): DocumentBuilderFactory =
            DocumentBuilderFactory.newInstance().apply {
                setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                setFeature("http://xml.org/sax/features/external-general-entities", false)
                setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                isNamespaceAware = false
                isExpandEntityReferences = false
            }

        private fun deleteRecursively(root: Path) {
            if (!Files.exists(root)) return
            Files.walk(root).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }
}
