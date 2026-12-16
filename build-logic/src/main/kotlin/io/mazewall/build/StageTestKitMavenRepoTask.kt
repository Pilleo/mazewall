package io.mazewall.build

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
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/** Stages verified Gradle module cache entries into a local offline Maven repository for TestKit. */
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
        val files21 = gradleUserHomeDir.get().asFile.toPath().resolve("caches/modules-2/files-2.1")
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
        private val PARENT_BLOCK_REGEX =
            Regex("""<parent>(.*?)</parent>""", setOf(RegexOption.DOT_MATCHES_ALL))
        private val GROUP_ID_REGEX = Regex("""<groupId>\s*([^<\s]+)\s*</groupId>""")
        private val ARTIFACT_ID_REGEX = Regex("""<artifactId>\s*([^<\s]+)\s*</artifactId>""")
        private val VERSION_REGEX = Regex("""<version>\s*([^<\s]+)\s*</version>""")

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
                val content = Files.readString(file)
                val parentBlock = PARENT_BLOCK_REGEX.find(content)?.groupValues?.get(1) ?: return emptyList()
                val parentGroup = GROUP_ID_REGEX.find(parentBlock)?.groupValues?.get(1)
                val parentArtifact = ARTIFACT_ID_REGEX.find(parentBlock)?.groupValues?.get(1)
                val parentVersion = VERSION_REGEX.find(parentBlock)?.groupValues?.get(1)
                if (parentGroup != null && parentArtifact != null && parentVersion != null) {
                    return listOf("$parentGroup:$parentArtifact:$parentVersion")
                }
            }
            return emptyList()
        }

        private fun deleteRecursively(root: Path) {
            if (!Files.exists(root)) return
            Files.walk(root).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }
}
