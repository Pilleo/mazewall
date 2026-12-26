package io.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.UntrackedTask
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

data class AtlasModuleMetadata(
    val modulePath: String,
    val directory: String,
    val apiSnapshotPath: String?,
)

data class AtlasModuleSummary(
    val modulePath: String,
    val fileCount: Int,
    val locCount: Int,
    val apiLines: Int?,
    val apiConceptCount: Int?,
    val jpmsSummary: String,
    val dependencies: List<String>,
)

data class AtlasEntrypoint(
    val modulePath: String,
    val name: String,
    val relativePath: String,
)

data class AtlasPackageHotspot(
    val packageName: String,
    val fileCount: Int,
)

data class AtlasSnapshot(
    val lastVerified: String,
    val modules: List<AtlasModuleSummary>,
    val totalFiles: Int,
    val totalLoc: Int,
    val totalApiLines: Int,
    val totalApiConcepts: Int,
    val entrypoints: List<AtlasEntrypoint>,
    val seccompComposers: List<String>,
    val landlockAppliers: List<String>,
    val stateMachineFiles: List<String>,
    val topPackages: List<AtlasPackageHotspot>,
)

/** Deterministically scans module topology, JPMS boundaries, entrypoints, and kernel sprawl into `docs/architecture/atlas.md`. */
object ArchitectureAtlasPolicy {
    const val ATLAS_RELATIVE_PATH = "docs/architecture/atlas.md"
    const val METRICS_REPORT_RELATIVE_PATH = "build/reports/architecture/metrics.md"
    const val MAX_ATLAS_LINES = 180
    const val DEFAULT_LAST_VERIFIED = "2026-12-24"
    const val TOP_PACKAGE_LIMIT = 6

    val PUBLISHED_MODULES: List<AtlasModuleMetadata> =
        listOf(
            AtlasModuleMetadata(":platform", "platform", "platform/api/platform.api"),
            AtlasModuleMetadata(":enforcer", "enforcer", "enforcer/api/enforcer.api"),
            AtlasModuleMetadata(":profiler", "profiler", "profiler/api/profiler.api"),
            AtlasModuleMetadata(":portals:runtime", "portals/runtime", "portals/runtime/api/runtime.api"),
            AtlasModuleMetadata(":portals:codegen", "portals/codegen", "portals/codegen/api/codegen.api"),
            AtlasModuleMetadata(":portals:worker", "portals/worker", "portals/worker/api/worker.api"),
            AtlasModuleMetadata(":portals:processor", "portals/processor", null),
            AtlasModuleMetadata(":sbob:annotations", "sbob/annotations", null),
            AtlasModuleMetadata(":sbob:schema", "sbob/schema", "sbob/schema/api/schema.api"),
            AtlasModuleMetadata(":sbob:core", "sbob/core", "sbob/core/api/core.api"),
            AtlasModuleMetadata(":sbob:graalvm-feature", "sbob/graalvm-feature", "sbob/graalvm-feature/api/graalvm-feature.api"),
            AtlasModuleMetadata(":sbob:cli", "sbob/cli", "sbob/cli/api/cli.api"),
            AtlasModuleMetadata(":sbob:gradle-plugin", "sbob/gradle-plugin", "sbob/gradle-plugin/api/gradle-plugin.api"),
            AtlasModuleMetadata(":sbob:runtime", "sbob/runtime", "sbob/runtime/api/runtime.api"),
            AtlasModuleMetadata(":sbob:agent", "sbob/agent", "sbob/agent/api/agent.api"),
            AtlasModuleMetadata(":sbob:spring-boot", "sbob/spring-boot", "sbob/spring-boot/api/spring-boot.api"),
            AtlasModuleMetadata(":sbob:adapters", "sbob/adapters", "sbob/adapters/api/adapters.api"),
            AtlasModuleMetadata(":sbob:micronaut", "sbob/micronaut", null),
        )

    private val PACKAGE_PATTERN = Regex("(?m)^package\\s+([A-Za-z0-9_.]+)\\s*;?\\s*$")
    private val DEP_PATTERN = Regex("""^\s*(?:api|implementation)\(project\("(:[^"]+)"\)\)""")
    private val API_CONCEPT_PATTERN =
        Regex("""^public (?:final |abstract |sealed )?(?:class|interface|enum|annotation)\s+""")
    private val KT_MAIN_PATTERN = Regex("""(?m)^\s*(?:(?:public|internal)\s+)?fun\s+main\s*\(""")
    private val JAVA_MAIN_PATTERN = Regex("""(?m)\bpublic\s+static\s+void\s+main\s*\(""")
    private val CHECK_ARCH_PATTERN = Regex("""\.checkArch\s*\(""")
    private val LANDLOCK_APPLIER_PATTERN =
        Regex(
            """\b(?:LANDLOCK_RESTRICT_SELF_NR|landlockRestrictSelf|Landlock\.apply|LandlockWriteAllowlist\.install|SubprocessLandlockComposer\.apply|PreparedLandlock\.apply|installReadOnlyLandlock)\b""",
        )
    private val LAST_VERIFIED_PATTERN = Regex("""(?m)^last_verified:\s*(\S+)\s*$""")
    private val JPMS_EXPORT_PATTERN = Regex("""(?m)^\s*exports\s+([A-Za-z0-9_.]+)(\s+to\b)?""")

    private val SECCOMP_COMPOSER_EXCLUDED_FILES = setOf("BpfBuilder.kt", "BpfProgram.kt")
    private val LANDLOCK_EXCLUDED_FILES =
        setOf(
            "NativeConstants.kt",
            "NativeEngine.kt",
            "RealNativeProcess.kt",
            "RealNativeSubprocess.kt",
            "ProcessSyscallInvoker.kt",
            "SubprocessSyscallInvoker.kt",
        )

    fun extractLastVerified(atlasFile: Path): String {
        if (!Files.isRegularFile(atlasFile)) return DEFAULT_LAST_VERIFIED
        val text = Files.readString(atlasFile)
        return LAST_VERIFIED_PATTERN.find(text)?.groupValues?.get(1) ?: DEFAULT_LAST_VERIFIED
    }

    fun scanRepository(
        repositoryRoot: Path,
        modules: List<AtlasModuleMetadata> = PUBLISHED_MODULES,
        lastVerified: String = DEFAULT_LAST_VERIFIED,
    ): AtlasSnapshot {
        val root = repositoryRoot.toAbsolutePath().normalize()
        val moduleSummaries = mutableListOf<AtlasModuleSummary>()
        val entrypoints = mutableListOf<AtlasEntrypoint>()
        val seccompComposers = sortedSetOf<String>()
        val landlockAppliers = sortedSetOf<String>()
        val stateMachineFiles = sortedSetOf<String>()
        val packageCounts = mutableMapOf<String, Int>()

        for (meta in modules) {
            val moduleRoot = root.resolve(meta.directory)
            val sourceRoots =
                PackageTopologyPolicy.PUBLISHED_MODULE_ROOTS[meta.modulePath]
                    ?: listOf("${meta.directory}/src/main/kotlin", "${meta.directory}/src/main/java")
            var fileCount = 0
            var locCount = 0

            for (srcRel in sourceRoots) {
                val srcDir = root.resolve(srcRel).toFile()
                if (!srcDir.isDirectory) continue
                srcDir
                    .walkTopDown()
                    .filter { it.isFile && (it.extension == "kt" || it.extension == "java") && it.name != "module-info.java" }
                    .sortedBy { it.invariantSeparatorsPath }
                    .forEach { file ->
                        val text = file.readText()
                        val rel = root.relativize(file.toPath().toAbsolutePath().normalize()).toString().replace(File.separatorChar, '/')
                        fileCount += 1
                        locCount += countLines(text)
                        PACKAGE_PATTERN.find(text)?.groupValues?.get(1)?.let { pkg ->
                            packageCounts[pkg] = (packageCounts[pkg] ?: 0) + 1
                        }
                        if (KT_MAIN_PATTERN.containsMatchIn(text) || JAVA_MAIN_PATTERN.containsMatchIn(text)) {
                            entrypoints += AtlasEntrypoint(meta.modulePath, file.nameWithoutExtension, rel)
                        }
                        if (file.name !in SECCOMP_COMPOSER_EXCLUDED_FILES && CHECK_ARCH_PATTERN.containsMatchIn(text)) {
                            seccompComposers += rel
                        }
                        if (file.name !in LANDLOCK_EXCLUDED_FILES && LANDLOCK_APPLIER_PATTERN.containsMatchIn(text)) {
                            landlockAppliers += rel
                        }
                        if (file.name.endsWith("Machine.kt")) {
                            stateMachineFiles += rel
                        }
                    }
            }

            val apiFile = meta.apiSnapshotPath?.let(root::resolve)
            val apiLines = if (apiFile != null && Files.isRegularFile(apiFile)) Files.readAllLines(apiFile).size else null
            val apiConcepts =
                if (apiFile != null && Files.isRegularFile(apiFile)) {
                    Files.readAllLines(apiFile).count { line ->
                        API_CONCEPT_PATTERN.containsMatchIn(line) && !line.contains('$')
                    }
                } else {
                    null
                }

            moduleSummaries +=
                AtlasModuleSummary(
                    modulePath = meta.modulePath,
                    fileCount = fileCount,
                    locCount = locCount,
                    apiLines = apiLines,
                    apiConceptCount = apiConcepts,
                    jpmsSummary = parseJpmsSummary(moduleRoot.resolve("src/main/java/module-info.java")),
                    dependencies = parseBuildDependencies(moduleRoot.resolve("build.gradle.kts")),
                )
        }

        val sortedEntrypoints = entrypoints.sortedWith(compareBy({ it.modulePath }, { it.relativePath }))
        val topPackages =
            packageCounts.entries
                .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
                .take(TOP_PACKAGE_LIMIT)
                .map { AtlasPackageHotspot(it.key, it.value) }

        return AtlasSnapshot(
            lastVerified = lastVerified,
            modules = moduleSummaries,
            totalFiles = moduleSummaries.sumOf { it.fileCount },
            totalLoc = moduleSummaries.sumOf { it.locCount },
            totalApiLines = moduleSummaries.sumOf { it.apiLines ?: 0 },
            totalApiConcepts = moduleSummaries.sumOf { it.apiConceptCount ?: 0 },
            entrypoints = sortedEntrypoints,
            seccompComposers = seccompComposers.toList(),
            landlockAppliers = landlockAppliers.toList(),
            stateMachineFiles = stateMachineFiles.toList(),
            topPackages = topPackages,
        )
    }

    fun renderMarkdown(snapshot: AtlasSnapshot): String {
        val rendered =
            buildString {
                appendLine("---")
                appendLine("status: active")
                appendLine("owner_packages: [\"io.mazewall.build\"]")
                appendLine("last_verified: ${snapshot.lastVerified}")
                appendLine("---")
                appendLine()
                appendLine("# Mazewall Architecture Atlas & Sprawl Ledger")
                appendLine()
                appendLine(
                    "Auto-generated L1 boundary atlas (structural topology only). Regenerate with `./gradlew updateArchitectureAtlas`; " +
                        "verified in `unitCheck` by `:verifyArchitectureAtlas`. Volume metrics (files, LOC, `.api` lines, concepts, package hotspots) " +
                        "come from `./gradlew reportArchitectureMetrics`.",
                )
                appendLine()
                appendLine("## Kernel Surface & Sprawl Ledger")
                appendLine()
                appendLine("| Metric | Count | Details |")
                appendLine("|---|---|---|")
                appendLine("| Published modules | ${snapshot.modules.size} | Listed in the module table below |")
                appendLine("| Production `main()` entrypoints | ${snapshot.entrypoints.size} | Listed in the entrypoint table below |")
                appendLine(
                    "| Seccomp BPF composers | ${snapshot.seccompComposers.size} | " +
                        formatBasenames(snapshot.seccompComposers) + " |",
                )
                appendLine(
                    "| Landlock appliers | ${snapshot.landlockAppliers.size} | " +
                        formatBasenames(snapshot.landlockAppliers) + " |",
                )
                appendLine(
                    "| `*Machine.kt` state machines | ${snapshot.stateMachineFiles.size} | " +
                        formatBasenames(snapshot.stateMachineFiles) + " |",
                )
                appendLine()
                appendLine("## Module JPMS Exports & Dependencies")
                appendLine()
                appendLine("| Module | JPMS Exports | Module Dependencies |")
                appendLine("|---|---|---|")
                for (mod in snapshot.modules) {
                    val depsText = if (mod.dependencies.isEmpty()) "—" else mod.dependencies.joinToString(", ") { "`$it`" }
                    appendLine("| `${mod.modulePath}` | ${mod.jpmsSummary} | $depsText |")
                }
                appendLine()
                appendLine("## Module Dependency Graph")
                appendLine()
                appendLine("```mermaid")
                appendLine("flowchart LR")
                val knownModules = snapshot.modules.map { it.modulePath }.toSet()
                for (mod in snapshot.modules) {
                    appendLine("    ${mermaidId(mod.modulePath)}[\"${mod.modulePath}\"]")
                }
                for (mod in snapshot.modules) {
                    for (dep in mod.dependencies) {
                        if (dep in knownModules) {
                            appendLine("    ${mermaidId(mod.modulePath)} --> ${mermaidId(dep)}")
                        }
                    }
                }
                appendLine("```")
                appendLine()
                appendLine("## Production `main()` Entrypoints")
                appendLine()
                appendLine("| Module | Entrypoint | Source Path |")
                appendLine("|---|---|---|")
                for (entry in snapshot.entrypoints) {
                    appendLine("| `${entry.modulePath}` | `${entry.name}` | `${entry.relativePath}` |")
                }
            }
        val lineCount = rendered.trimEnd('\n').lineSequence().count()
        check(lineCount <= MAX_ATLAS_LINES) {
            "Generated $ATLAS_RELATIVE_PATH exceeds line budget ($lineCount > $MAX_ATLAS_LINES lines)"
        }
        return rendered
    }

    fun renderMetricsMarkdown(snapshot: AtlasSnapshot): String =
        buildString {
            appendLine("# Mazewall Architecture Volume Metrics")
            appendLine()
            appendLine("Generated on demand by `./gradlew reportArchitectureMetrics` (not tracked in Git).")
            appendLine()
            appendLine("## Summary")
            appendLine()
            appendLine("| Metric | Count | Details |")
            appendLine("|---|---|---|")
            appendLine("| Published modules | ${snapshot.modules.size} | `${snapshot.totalFiles}` files, `${snapshot.totalLoc}` LOC (`src/main`) |")
            appendLine(
                "| Public `.api` surface | ${snapshot.totalApiLines} lines | " +
                    "${snapshot.totalApiConcepts} top-level public concepts (no `$` synthetics) |",
            )
            appendLine(
                "| Top $TOP_PACKAGE_LIMIT package hotspots | ${snapshot.topPackages.sumOf { it.fileCount }} files | " +
                    snapshot.topPackages.joinToString(", ") { "`${it.packageName}` (${it.fileCount})" } + " |",
            )
            appendLine()
            appendLine("## Module Mass")
            appendLine()
            appendLine("| Module | Files | LOC | `.api` Lines | Concepts |")
            appendLine("|---|---:|---:|---:|---:|")
            for (mod in snapshot.modules) {
                val apiLinesText = mod.apiLines?.toString() ?: "—"
                val apiConceptsText = mod.apiConceptCount?.toString() ?: "—"
                appendLine("| `${mod.modulePath}` | ${mod.fileCount} | ${mod.locCount} | $apiLinesText | $apiConceptsText |")
            }
        }

    fun verify(
        repositoryRoot: Path,
        atlasPath: Path,
        modules: List<AtlasModuleMetadata> = PUBLISHED_MODULES,
    ) {
        check(Files.isRegularFile(atlasPath)) {
            "Missing architecture atlas file: $atlasPath. Run ./gradlew updateArchitectureAtlas"
        }
        val existing = Files.readString(atlasPath)
        val existingLineCount = existing.trimEnd('\n').lineSequence().count()
        check(existingLineCount <= MAX_ATLAS_LINES) {
            "Architecture atlas exceeds $MAX_ATLAS_LINES-line budget ($existingLineCount lines): $atlasPath"
        }
        val snapshot = scanRepository(repositoryRoot, modules, extractLastVerified(atlasPath))
        val expected = renderMarkdown(snapshot)
        if (existing != expected) {
            val diffHint = firstDifferenceSummary(existing, expected)
            error(
                "Architecture atlas drift detected in $ATLAS_RELATIVE_PATH ($diffHint). " +
                    "Run ./gradlew updateArchitectureAtlas and commit the updated file.",
            )
        }
    }

    fun update(
        repositoryRoot: Path,
        atlasPath: Path,
        modules: List<AtlasModuleMetadata> = PUBLISHED_MODULES,
    ): AtlasSnapshot {
        val lastVerified = extractLastVerified(atlasPath)
        val snapshot = scanRepository(repositoryRoot, modules, lastVerified)
        val rendered = renderMarkdown(snapshot)
        Files.createDirectories(atlasPath.parent)
        Files.writeString(atlasPath, rendered)
        return snapshot
    }

    private fun parseJpmsSummary(moduleInfo: Path): String {
        if (!Files.isRegularFile(moduleInfo)) return "automatic"
        var publicExports = 0
        var qualifiedExports = 0
        JPMS_EXPORT_PATTERN.findAll(Files.readString(moduleInfo)).forEach { match ->
            if (match.groupValues[2].isNotBlank()) {
                qualifiedExports += 1
            } else {
                publicExports += 1
            }
        }
        return if (qualifiedExports > 0) "$publicExports public, $qualifiedExports qualified" else "$publicExports public"
    }

    private fun parseBuildDependencies(buildScript: Path): List<String> {
        if (!Files.isRegularFile(buildScript)) return emptyList()
        return Files
            .readAllLines(buildScript)
            .mapNotNull { line -> DEP_PATTERN.find(line)?.groupValues?.get(1) }
            .distinct()
            .sorted()
    }

    private fun countLines(text: String): Int = if (text.isEmpty()) 0 else text.count { it == '\n' } + if (text.endsWith('\n')) 0 else 1

    private fun formatBasenames(paths: List<String>): String = if (paths.isEmpty()) "none" else paths.joinToString(", ") { "`${it.substringAfterLast('/')}`" }

    private fun mermaidId(modulePath: String): String =
        modulePath
            .removePrefix(":")
            .replace(":", "_")
            .replace("-", "_")

    private fun firstDifferenceSummary(
        actual: String,
        expected: String,
    ): String {
        val actualLines = actual.lines()
        val expectedLines = expected.lines()
        val maxLines = maxOf(actualLines.size, expectedLines.size)
        for (index in 0 until maxLines) {
            val a = actualLines.getOrNull(index)
            val e = expectedLines.getOrNull(index)
            if (a != e) {
                return "line ${index + 1}: expected '${e ?: "<EOF>"}', actual '${a ?: "<EOF>"}'"
            }
        }
        return "whitespace or trailing newline mismatch"
    }
}

/** Fails closed when `docs/architecture/atlas.md` drifts from production sources, JPMS descriptors, or `.api` dumps. */
@CacheableTask
abstract class VerifyArchitectureAtlas : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val productionSources: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val moduleDescriptors: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val moduleBuildScripts: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val apiSnapshots: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val atlasFile: RegularFileProperty

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        ArchitectureAtlasPolicy.verify(
            repositoryRoot = repositoryRoot.get().asFile.toPath(),
            atlasPath = atlasFile.get().asFile.toPath(),
        )
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}

/** Writes volatile module volume metrics to a local build report. */
@UntrackedTask(because = "Generates an on-demand local architecture metrics report")
abstract class ReportArchitectureMetrics : DefaultTask() {
    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:Internal
    abstract val reportFile: RegularFileProperty

    @TaskAction
    fun report() {
        val snapshot = ArchitectureAtlasPolicy.scanRepository(repositoryRoot.get().asFile.toPath())
        val rendered = ArchitectureAtlasPolicy.renderMetricsMarkdown(snapshot)
        val out = reportFile.get().asFile.toPath()
        Files.createDirectories(out.parent)
        Files.writeString(out, rendered)
        logger.lifecycle(
            "Wrote {} ({} modules, {} files, {} LOC, {} .api lines, {} concepts)",
            out,
            snapshot.modules.size,
            snapshot.totalFiles,
            snapshot.totalLoc,
            snapshot.totalApiLines,
            snapshot.totalApiConcepts,
        )
    }
}

/** Regenerates the tracked `docs/architecture/atlas.md` file in place. */
@UntrackedTask(because = "Regenerates tracked docs/architecture/atlas.md in place")
abstract class UpdateArchitectureAtlas : DefaultTask() {
    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:Internal
    abstract val atlasFile: RegularFileProperty

    @TaskAction
    fun update() {
        val atlasPath = atlasFile.get().asFile.toPath()
        val snapshot =
            ArchitectureAtlasPolicy.update(
                repositoryRoot = repositoryRoot.get().asFile.toPath(),
                atlasPath = atlasPath,
            )
        val lineCount = Files.readAllLines(atlasPath).size
        logger.lifecycle(
            "Updated {} ({} lines; {} files, {} LOC, {} mains, {} seccomp composers, {} landlock appliers, {} state machines)",
            atlasPath,
            lineCount,
            snapshot.totalFiles,
            snapshot.totalLoc,
            snapshot.entrypoints.size,
            snapshot.seccompComposers.size,
            snapshot.landlockAppliers.size,
            snapshot.stateMachineFiles.size,
        )
    }
}
