package io.mazewall.build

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
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/** Enforces a shrinking allowlist for `java.lang.reflect` usages across core test roots. */
object TestReflectionRatchetPolicy {
    const val ALLOWLIST_RELATIVE_PATH = "config/detekt/test-reflection-allowlist.txt"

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
            "portals/runtime/src/test/kotlin",
            "portals/runtime/src/integrationTest/kotlin",
            "portals/codegen/src/test/kotlin",
            "portals/codegen/src/test/java",
            "portals/worker/src/test/kotlin",
            "portals/worker/src/integrationTest/kotlin",
        )

    private val REFLECTION_REFERENCE =
        Regex(
            """\bjava\.lang\.reflect\.|\bgetDeclared(?:Field|Method|Constructor)s?\s*\(|\b(?:setAccessible|isAccessible)\b|\bprivateLookupIn\s*\(|\bkotlin\.reflect\.""",
        )

    data class Evaluation(
        val unallowlisted: List<String>,
        val staleAllowlistEntries: List<String>,
        val duplicateAllowlistEntries: List<String>,
    ) {
        val hasViolations: Boolean
            get() =
                unallowlisted.isNotEmpty() ||
                    staleAllowlistEntries.isNotEmpty() ||
                    duplicateAllowlistEntries.isNotEmpty()

        fun formatMessage(): String =
            buildString {
                appendLine("Test reflection ratchet failed ($ALLOWLIST_RELATIVE_PATH):")
                if (unallowlisted.isNotEmpty()) {
                    appendLine("  Unallowlisted java.lang.reflect usages:")
                    unallowlisted.forEach { appendLine("    - $it") }
                }
                if (staleAllowlistEntries.isNotEmpty()) {
                    appendLine("  Stale allowlist entries (remove once cleaned up):")
                    staleAllowlistEntries.forEach { appendLine("    - $it") }
                }
                if (duplicateAllowlistEntries.isNotEmpty()) {
                    appendLine("  Duplicate allowlist entries:")
                    duplicateAllowlistEntries.forEach { appendLine("    - $it") }
                }
            }.trimEnd()
    }

    fun parseAllowlist(lines: List<String>): Pair<Set<String>, List<String>> {
        val entries = linkedSetOf<String>()
        val duplicates = linkedSetOf<String>()
        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val normalized = trimmed.replace('\\', '/')
            if (!entries.add(normalized)) {
                duplicates.add(normalized)
            }
        }
        return entries to duplicates.sorted()
    }

    fun evaluate(
        filesByRelativePath: Map<String, String>,
        allowlistLines: List<String>,
    ): Evaluation {
        val (allowlisted, duplicates) = parseAllowlist(allowlistLines)
        val reflectionFiles =
            filesByRelativePath.entries
                .asSequence()
                .filter { (_, content) -> REFLECTION_REFERENCE.containsMatchIn(content) }
                .map { (path, _) -> path }
                .toSet()
        val unallowlisted = reflectionFiles.filterNot(allowlisted::contains).sorted()
        val stale = allowlisted.filterNot(reflectionFiles::contains).sorted()
        return Evaluation(
            unallowlisted = unallowlisted,
            staleAllowlistEntries = stale,
            duplicateAllowlistEntries = duplicates,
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
}

/** Rejects unallowlisted `java.lang.reflect` references and stale allowlist entries in core test roots. */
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
