package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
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

/** Enforces a monotonic per-file site-count allowlist for reflection usages across core test roots. */
object TestReflectionRatchetPolicy {
    const val ALLOWLIST_RELATIVE_PATH = "config/detekt/test-reflection-allowlist.txt"
    const val MAX_TOTAL_SITES_PREFIX = "# max_total_sites"
    private const val MAX_TOTAL_SITES_KEY = "max_total_sites"

    val CORE_TEST_ROOTS: List<String> =
        listOf(
            "platform/src/test/kotlin",
            "platform/src/test/java",
            "platform/src/integrationTest/kotlin",
            "enforcer/src/test/kotlin",
            "enforcer/src/test/java",
            "enforcer/src/integrationTest/kotlin",
            "enforcer/src/freshJvmTest/kotlin",
            "enforcer/src/confinedIntegrationTest/kotlin",
            "profiler/src/test/kotlin",
            "profiler/src/test/java",
            "profiler/src/integrationTest/kotlin",
            "profiler/src/freshJvmTest/kotlin",
            "profiler/src/freshJvmTest/java",
            "kernelhound/src/test/kotlin",
            "kernelhound/src/test/java",
            "kernelhound/src/integrationTest/kotlin",
            "kernelhound/src/freshJvmTest/kotlin",
            "kernelhound/src/freshJvmTest/java",
            "portals/runtime/src/test/kotlin",
            "portals/runtime/src/integrationTest/kotlin",
            "portals/codegen/src/test/kotlin",
            "portals/codegen/src/test/java",
            "portals/worker/src/test/kotlin",
            "portals/worker/src/integrationTest/kotlin",
            "tests/repository/src/test/kotlin",
            "tests/repository/src/test/java",
            "test-support/shared/src/main/kotlin",
            "test-support/shared/src/main/java",
            "test-support/shared/src/test/kotlin",
            "test-support/shared/src/test/java",
            "test-support/enforcer-fixtures/src/main/kotlin",
            "test-support/enforcer-fixtures/src/main/java",
            "test-support/enforcer-fixtures/src/test/kotlin",
            "test-support/enforcer-fixtures/src/test/java",
            "test-support/native-fixtures/src/main/kotlin",
            "test-support/native-fixtures/src/main/java",
            "test-support/native-fixtures/src/test/kotlin",
            "test-support/native-fixtures/src/test/java",
            "test-support/containers/src/main/kotlin",
            "test-support/containers/src/main/java",
            "test-support/containers/src/test/kotlin",
            "test-support/containers/src/test/java",
            "integrations/spring/mazewall-spring-boot/src/test/java",
            "sbob/annotations/src/test/java",
            "sbob/schema/src/test/kotlin",
            "sbob/schema/src/test/java",
            "sbob/core/src/test/kotlin",
            "sbob/core/src/test/java",
            "sbob/graalvm-feature/src/test/kotlin",
            "sbob/graalvm-feature/src/test/java",
            "sbob/cli/src/test/kotlin",
            "sbob/cli/src/test/java",
            "sbob/gradle-plugin/src/test/kotlin",
            "sbob/gradle-plugin/src/test/java",
            "sbob/runtime/src/test/kotlin",
            "sbob/runtime/src/test/java",
            "sbob/agent/src/test/kotlin",
            "sbob/agent/src/test/java",
            "sbob/agent/src/integrationTest/kotlin",
            "sbob/agent/src/integrationTest/java",
            "sbob/spring-boot/src/test/kotlin",
            "sbob/spring-boot/src/test/java",
            "sbob/spring-boot/src/integrationTest/kotlin",
            "sbob/spring-boot/src/integrationTest/java",
            "sbob/micronaut/src/test/java",
            "tools/ci/src/test/kotlin",
        )

    private val REFLECTION_REFERENCE =
        Regex(
            """\bjava\.lang\.reflect\.|\bgetDeclared(?:Field|Method|Constructor|Class)(?:s|es)?\s*\(|\.declared(?:Fields|Methods|Constructors|Classes)\b|\b(?:setAccessible|trySetAccessible|isAccessible)\b|\bprivateLookupIn\s*\(|\bMethodHandles\s*\.|\bkotlin\.reflect\.""",
        )

    data class SiteCountEntry(
        val path: String,
        val actualCount: Int,
        val allowedCount: Int,
    )

    data class TotalSiteBudget(
        val actualTotal: Int,
        val allowedTotal: Int,
        val maxTotal: Int,
    )

    data class ShrinkResult(
        val entries: List<SiteCountEntry>,
        val previousMaxTotalSites: Int?,
        val updatedMaxTotalSites: Int?,
    )

    data class ParsedAllowlist(
        val entries: Map<String, Int>,
        val maxTotalSites: Int?,
        val malformedMaxTotalSites: Boolean,
        val duplicates: List<String>,
        val malformed: List<String>,
    )

    data class Evaluation(
        val unallowlisted: List<SiteCountEntry>,
        val increased: List<SiteCountEntry>,
        val stale: List<SiteCountEntry>,
        val missingMaxTotalSites: Boolean = false,
        val exceededMaxTotalSites: TotalSiteBudget? = null,
        val staleMaxTotalSites: TotalSiteBudget? = null,
        val duplicateAllowlistEntries: List<String>,
        val malformedAllowlistEntries: List<String>,
        val actualCounts: Map<String, Int>,
    ) {
        val hasExpansionViolations: Boolean
            get() =
                unallowlisted.isNotEmpty() ||
                    increased.isNotEmpty() ||
                    missingMaxTotalSites ||
                    exceededMaxTotalSites != null ||
                    duplicateAllowlistEntries.isNotEmpty() ||
                    malformedAllowlistEntries.isNotEmpty()

        val hasViolations: Boolean
            get() =
                hasExpansionViolations ||
                    stale.isNotEmpty() ||
                    staleMaxTotalSites != null

        fun formatMessage(): String =
            buildString {
                appendLine("Test reflection ratchet failed ($ALLOWLIST_RELATIVE_PATH):")
                if (unallowlisted.isNotEmpty()) {
                    appendLine("  Unallowlisted reflection usages:")
                    unallowlisted.forEach { appendLine("    - ${it.path} (actual=${it.actualCount})") }
                }
                if (increased.isNotEmpty()) {
                    appendLine("  Increased reflection site counts (shrink or refactor):")
                    increased.forEach { appendLine("    - ${it.path} (actual=${it.actualCount}, allowed=${it.allowedCount})") }
                }
                if (stale.isNotEmpty()) {
                    appendLine("  Stale allowlist entries (run ./gradlew shrinkTestReflectionRatchet):")
                    stale.forEach { appendLine("    - ${it.path} (actual=${it.actualCount}, allowed=${it.allowedCount})") }
                }
                if (missingMaxTotalSites) {
                    appendLine("  Missing required '$MAX_TOTAL_SITES_PREFIX = <non-negative int>' ceiling header")
                }
                exceededMaxTotalSites?.let {
                    appendLine(
                        "  Total reflection sites exceed '$MAX_TOTAL_SITES_PREFIX' ceiling (actual=${it.actualTotal}, allowed=${it.allowedTotal}, max=${it.maxTotal})",
                    )
                }
                staleMaxTotalSites?.let {
                    appendLine(
                        "  Stale '$MAX_TOTAL_SITES_PREFIX' ceiling (actual=${it.actualTotal}, max=${it.maxTotal}; run ./gradlew shrinkTestReflectionRatchet)",
                    )
                }
                if (duplicateAllowlistEntries.isNotEmpty()) {
                    appendLine("  Duplicate allowlist entries:")
                    duplicateAllowlistEntries.forEach { appendLine("    - $it") }
                }
                if (malformedAllowlistEntries.isNotEmpty()) {
                    appendLine("  Malformed allowlist entries (expected '<path> = <positive int>'):")
                    malformedAllowlistEntries.forEach { appendLine("    - $it") }
                }
            }.trimEnd()
    }

    fun countReflectionReferences(content: String): Int = REFLECTION_REFERENCE.findAll(content).count()

    private fun isMaxTotalSitesDirective(trimmedLine: String): Boolean {
        if (!trimmedLine.startsWith("#")) return false
        val body = trimmedLine.removePrefix("#").trim()
        return body == MAX_TOTAL_SITES_KEY ||
            (body.contains("=") && body.substringBefore("=").trim() == MAX_TOTAL_SITES_KEY)
    }

    fun parseAllowlist(lines: List<String>): ParsedAllowlist {
        val entries = linkedMapOf<String, Int>()
        var maxTotalSites: Int? = null
        var malformedMaxTotalSites = false
        val duplicates = linkedSetOf<String>()
        val malformed = mutableListOf<String>()
        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            if (trimmed.startsWith("#")) {
                if (isMaxTotalSitesDirective(trimmed)) {
                    val body = trimmed.removePrefix("#").trim()
                    val parts = body.split("=")
                    val parsedMax = if (parts.size == 2) parts[1].trim().toIntOrNull() else null
                    if (parsedMax == null || parsedMax < 0) {
                        malformed.add(trimmed)
                        malformedMaxTotalSites = true
                    } else if (maxTotalSites != null) {
                        duplicates.add(MAX_TOTAL_SITES_PREFIX)
                    } else {
                        maxTotalSites = parsedMax
                    }
                }
                continue
            }
            val parts = trimmed.split("=")
            if (parts.size != 2) {
                malformed.add(trimmed)
                continue
            }
            val normalizedPath = parts[0].trim().replace('\\', '/')
            val maxCount = parts[1].trim().toIntOrNull()
            if (normalizedPath.isEmpty() || maxCount == null || maxCount <= 0) {
                malformed.add(trimmed)
                continue
            }
            if (entries.containsKey(normalizedPath)) {
                duplicates.add(normalizedPath)
            } else {
                entries[normalizedPath] = maxCount
            }
        }
        return ParsedAllowlist(
            entries = entries,
            maxTotalSites = maxTotalSites,
            malformedMaxTotalSites = malformedMaxTotalSites,
            duplicates = duplicates.sorted(),
            malformed = malformed,
        )
    }

    fun evaluate(
        filesByRelativePath: Map<String, String>,
        allowlistLines: List<String>,
    ): Evaluation {
        val parsed = parseAllowlist(allowlistLines)
        val actualCounts =
            filesByRelativePath.entries
                .asSequence()
                .map { (path, content) -> path to countReflectionReferences(content) }
                .filter { (_, count) -> count > 0 }
                .sortedBy { (path, _) -> path }
                .associateTo(linkedMapOf()) { it }

        val unallowlisted = mutableListOf<SiteCountEntry>()
        val increased = mutableListOf<SiteCountEntry>()
        val stale = mutableListOf<SiteCountEntry>()

        for ((path, actual) in actualCounts) {
            val allowed = parsed.entries[path]
            if (allowed == null) {
                unallowlisted.add(SiteCountEntry(path = path, actualCount = actual, allowedCount = 0))
            } else if (actual > allowed) {
                increased.add(SiteCountEntry(path = path, actualCount = actual, allowedCount = allowed))
            } else if (actual < allowed) {
                stale.add(SiteCountEntry(path = path, actualCount = actual, allowedCount = allowed))
            }
        }
        for ((path, allowed) in parsed.entries) {
            if (!actualCounts.containsKey(path)) {
                stale.add(SiteCountEntry(path = path, actualCount = 0, allowedCount = allowed))
            }
        }

        val actualTotal = actualCounts.values.sum()
        val allowedTotal = parsed.entries.values.sum()
        val missingMaxTotalSites =
            parsed.maxTotalSites == null &&
                !parsed.malformedMaxTotalSites &&
                (parsed.entries.isNotEmpty() || actualCounts.isNotEmpty())
        val exceededMaxTotalSites =
            parsed.maxTotalSites?.let { maxTotal ->
                if (actualTotal > maxTotal || allowedTotal > maxTotal) {
                    TotalSiteBudget(actualTotal = actualTotal, allowedTotal = allowedTotal, maxTotal = maxTotal)
                } else {
                    null
                }
            }
        val staleMaxTotalSites =
            parsed.maxTotalSites?.let { maxTotal ->
                if (exceededMaxTotalSites == null && actualTotal < maxTotal) {
                    TotalSiteBudget(actualTotal = actualTotal, allowedTotal = allowedTotal, maxTotal = maxTotal)
                } else {
                    null
                }
            }

        return Evaluation(
            unallowlisted = unallowlisted.sortedBy { it.path },
            increased = increased.sortedBy { it.path },
            stale = stale.sortedBy { it.path },
            missingMaxTotalSites = missingMaxTotalSites,
            exceededMaxTotalSites = exceededMaxTotalSites,
            staleMaxTotalSites = staleMaxTotalSites,
            duplicateAllowlistEntries = parsed.duplicates,
            malformedAllowlistEntries = parsed.malformed,
            actualCounts = actualCounts,
        )
    }

    fun scanRepository(
        repositoryRoot: Path,
        testRelativeRoots: List<String> = CORE_TEST_ROOTS,
        allowlistLines: List<String>,
    ): Evaluation {
        val rootNormalized = repositoryRoot.toAbsolutePath().normalize()
        val files = linkedMapOf<String, String>()
        for (rootRel in testRelativeRoots) {
            val rootFile = rootNormalized.resolve(rootRel).toFile()
            if (!rootFile.exists()) continue
            rootFile
                .walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "java") }
                .sortedBy { it.invariantSeparatorsPath }
                .forEach { source ->
                    val rel =
                        rootNormalized
                            .relativize(source.toPath().toAbsolutePath().normalize())
                            .toString()
                            .replace(File.separatorChar, '/')
                    files[rel] = source.readText()
                }
        }
        return evaluate(files, allowlistLines)
    }

    fun shrinkAllowlist(
        repositoryRoot: Path,
        testRelativeRoots: List<String> = CORE_TEST_ROOTS,
        allowlistFile: Path,
    ): ShrinkResult {
        val existingLines = Files.readAllLines(allowlistFile)
        val evaluation =
            scanRepository(
                repositoryRoot = repositoryRoot,
                testRelativeRoots = testRelativeRoots,
                allowlistLines = existingLines,
            )
        check(!evaluation.hasExpansionViolations) { evaluation.formatMessage() }
        if (evaluation.stale.isEmpty() && evaluation.staleMaxTotalSites == null) {
            return ShrinkResult(emptyList(), null, null)
        }

        val actualTotal = evaluation.actualCounts.values.sum()
        val rawHeaderComments = existingLines.takeWhile { it.trim().isEmpty() || it.trim().startsWith("#") }
        var replacedCeiling = false
        val updatedHeaderComments =
            rawHeaderComments.map { line ->
                if (isMaxTotalSitesDirective(line.trim())) {
                    replacedCeiling = true
                    "$MAX_TOTAL_SITES_PREFIX = $actualTotal"
                } else {
                    line
                }
            }
        val updatedLines =
            buildList {
                addAll(updatedHeaderComments)
                if (!replacedCeiling && actualTotal > 0) {
                    add("$MAX_TOTAL_SITES_PREFIX = $actualTotal")
                }
                evaluation.actualCounts.forEach { (path, count) ->
                    add("$path = $count")
                }
            }
        Files.writeString(allowlistFile, updatedLines.joinToString(separator = "\n", postfix = "\n"))
        return ShrinkResult(
            entries = evaluation.stale,
            previousMaxTotalSites = evaluation.staleMaxTotalSites?.maxTotal,
            updatedMaxTotalSites = actualTotal,
        )
    }
}

/** Rejects unallowlisted/increased reflection references and stale allowlist entries in core test roots. */
@CacheableTask
abstract class VerifyTestReflectionRatchet : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val testSourceRoots: ConfigurableFileCollection

    @get:Input
    abstract val testRelativeRoots: ListProperty<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val allowlistFile: RegularFileProperty

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        val allowlistPath = allowlistFile.get().asFile.toPath()
        check(Files.isRegularFile(allowlistPath)) {
            "Missing test reflection allowlist file: $allowlistPath"
        }
        val evaluation =
            TestReflectionRatchetPolicy.scanRepository(
                repositoryRoot = repositoryRoot.get().asFile.toPath(),
                testRelativeRoots = testRelativeRoots.get(),
                allowlistLines = Files.readAllLines(allowlistPath),
            )
        check(!evaluation.hasViolations) { evaluation.formatMessage() }
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}

/** Shrinks `config/detekt/test-reflection-allowlist.txt` after cleaning up test reflection without accepting increases. */
@UntrackedTask(because = "Mutates the tracked reflection allowlist inventory in place")
abstract class ShrinkTestReflectionRatchet : DefaultTask() {
    @get:Input
    abstract val testRelativeRoots: ListProperty<String>

    @get:Internal
    abstract val allowlistFile: RegularFileProperty

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @TaskAction
    fun shrink() {
        val allowlistPath = allowlistFile.get().asFile.toPath()
        check(Files.isRegularFile(allowlistPath)) {
            "Missing test reflection allowlist file: $allowlistPath"
        }
        val shrunk =
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = repositoryRoot.get().asFile.toPath(),
                testRelativeRoots = testRelativeRoots.get(),
                allowlistFile = allowlistPath,
            )
        val ceilingNote =
            shrunk.previousMaxTotalSites
                ?.let { prev ->
                    " (max_total_sites $prev -> ${shrunk.updatedMaxTotalSites})"
                }.orEmpty()
        logger.lifecycle("Shrunk ${shrunk.entries.size} reflection allowlist entries$ceilingNote in $allowlistPath")
    }
}
