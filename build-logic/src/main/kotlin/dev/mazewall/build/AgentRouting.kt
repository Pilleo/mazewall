package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.file.Files
import java.nio.file.Path

/** Verifies that every published module is routed by an `AGENTS.md` and that all `AGENTS.md` links and anchors resolve. */
object AgentRoutingPolicy {
    private val SKIPPED_DIRS = setOf("build", ".gradle", ".git", "vendor", "node_modules")
    private val MARKDOWN_LINK_PATTERN = Regex("""(?<!!)\[[^\]]+]\(([^)\s]+)\)""")
    private val HEADING_PATTERN = Regex("""(?m)^#{1,6}\s+(.+?)\s*$""")
    private val IGNORED_SCHEMES = listOf("http:", "https:", "mailto:", "sidecar:", "file:")
    private val DISALLOWED_SLUG_CHARS = Regex("""[^a-z0-9 _-]""")

    fun verify(
        repositoryRoot: Path,
        modules: List<AtlasModuleMetadata> = ArchitectureAtlasPolicy.discoverPublishedModules(repositoryRoot),
    ) {
        val root = repositoryRoot.toAbsolutePath().normalize()
        val violations = mutableListOf<String>()
        val agentsFiles = collectAgentsFiles(root)
        val rootAgents = root.resolve("AGENTS.md")

        if (!Files.isRegularFile(rootAgents)) {
            violations += "Missing root AGENTS.md at $rootAgents"
        }

        // Rule 1: each discovered published module dir has an AGENTS.md in that dir or in an ancestor dir below repo root.
        for (mod in modules) {
            val moduleDir = root.resolve(mod.directory).normalize()
            if (!hasCoveringAgentsFile(root, moduleDir)) {
                violations += "Module ${mod.modulePath} (${mod.directory}) has no covering AGENTS.md in its directory or an ancestor below repo root."
            }
        }

        // Rule 2: every non-root AGENTS.md is linked from root AGENTS.md by relative path.
        val rootLinks =
            if (Files.isRegularFile(rootAgents)) {
                extractMarkdownLinks(Files.readString(rootAgents))
                    .filterNot { isIgnoredTarget(it) || it.startsWith('#') }
                    .map { link ->
                        val targetPart = link.substringBefore('#')
                        root.resolve(targetPart).normalize()
                    }.toSet()
            } else {
                emptySet()
            }

        for (agentsFile in agentsFiles) {
            if (agentsFile == rootAgents) continue
            if (agentsFile !in rootLinks) {
                val rel = root.relativize(agentsFile).toString().replace('\\', '/')
                violations += "Non-root $rel is not linked from root AGENTS.md."
            }
        }

        // Rule 3: in every AGENTS.md, each relative markdown link resolves to an existing file and valid heading anchor.
        for (agentsFile in agentsFiles) {
            val relAgents = root.relativize(agentsFile).toString().replace('\\', '/')
            val content = Files.readString(agentsFile)
            val baseDir = agentsFile.parent
            for (rawTarget in extractMarkdownLinks(content)) {
                if (isIgnoredTarget(rawTarget)) continue
                val filePart = rawTarget.substringBefore('#')
                val anchorPart = if (rawTarget.contains('#')) rawTarget.substringAfter('#') else null
                val targetFile =
                    if (filePart.isEmpty()) {
                        agentsFile
                    } else {
                        baseDir.resolve(filePart).normalize()
                    }

                if (!targetFile.startsWith(root)) {
                    violations += "$relAgents: link '$rawTarget' escapes repository root."
                    continue
                }
                if (!Files.exists(targetFile)) {
                    violations += "$relAgents: broken link target '$rawTarget'."
                    continue
                }
                if (!anchorPart.isNullOrEmpty() && targetFile.fileName.toString().endsWith(".md")) {
                    val slugs = extractHeadingSlugs(Files.readString(targetFile))
                    if (anchorPart !in slugs) {
                        val relTarget = root.relativize(targetFile).toString().replace('\\', '/')
                        violations += "$relAgents: broken anchor '#$anchorPart' in '$relTarget' (from link '$rawTarget')."
                    }
                }
            }
        }

        if (violations.isNotEmpty()) {
            val summary = violations.joinToString(separator = "\n") { "  - $it" }
            error("Agent routing verification failed with ${violations.size} violation(s):\n$summary")
        }
    }

    internal fun collectAgentsFiles(root: Path): List<Path> {
        val result = mutableListOf<Path>()
        Files.walk(root).use { stream ->
            stream
                .filter { path ->
                    val rel = root.relativize(path)
                    rel.none { part -> part.toString() in SKIPPED_DIRS }
                }.filter { path -> Files.isRegularFile(path) && path.fileName.toString() == "AGENTS.md" }
                .forEach { result.add(it.toAbsolutePath().normalize()) }
        }
        return result.sorted()
    }

    internal fun extractMarkdownLinks(markdown: String): List<String> = MARKDOWN_LINK_PATTERN.findAll(markdown).map { it.groupValues[1] }.toList()

    internal fun extractHeadingSlugs(markdown: String): Set<String> =
        HEADING_PATTERN
            .findAll(markdown)
            .map { match -> slugifyHeading(match.groupValues[1]) }
            .filter { it.isNotEmpty() }
            .toSet()

    internal fun slugifyHeading(heading: String): String =
        heading
            .trim()
            .lowercase()
            .replace(DISALLOWED_SLUG_CHARS, "")
            .replace(' ', '-')

    private fun hasCoveringAgentsFile(
        repoRoot: Path,
        moduleDir: Path,
    ): Boolean {
        var current: Path? = moduleDir
        while (current != null && current != repoRoot && current.startsWith(repoRoot)) {
            if (Files.isRegularFile(current.resolve("AGENTS.md"))) {
                return true
            }
            current = current.parent
        }
        return false
    }

    private fun isIgnoredTarget(target: String): Boolean {
        val lower = target.lowercase()
        return IGNORED_SCHEMES.any(lower::startsWith)
    }
}

/** Verifies `AGENTS.md` module coverage, root links, and markdown link/anchor integrity. */
@CacheableTask
abstract class VerifyAgentRouting : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val agentsFiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val linkedMarkdownFiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val settingsAndBuildScripts: ConfigurableFileCollection

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        AgentRoutingPolicy.verify(repositoryRoot.get().asFile.toPath())
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}
