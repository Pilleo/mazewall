package io.mazewall

import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import kotlin.io.path.readLines
import kotlin.io.path.walk
import kotlin.test.assertTrue

/**
 * Enforces the repository suppression hygiene policy:
 * 1. Every `@Suppress(...)` annotation in active `src/main` Kotlin sources (excluding frozen
 *    `:profiler-tier-e`) must carry a concrete `// SUPPRESSION-RATIONALE:` comment on the same
 *    line or immediately preceding line explaining why suppressing is beneficial.
 * 2. Every class listed in `config/detekt/detekt.yml` under `MissingUseCall.ignoreClass` must
 *    be justified by an explicit comment.
 */
class SuppressionRationaleArchitectureTest {
    @Test
    fun `every @Suppress in active src main has an adjacent SUPPRESSION-RATIONALE comment`() {
        val repoRoot = findRepoRoot()
        val activeMainRoots =
            listOf(
                "platform/src/main",
                "enforcer/src/main",
                "profiler/src/main",
                "portals/runtime/src/main",
                "portals/worker/src/main",
                "portals/codegen/src/main",
                "sbob/annotations/src/main",
                "sbob/schema/src/main",
                "sbob/core/src/main",
                "sbob/runtime/src/main",
                "sbob/agent/src/main",
                "sbob/cli/src/main",
                "sbob/graalvm-feature/src/main",
                "sbob/gradle-plugin/src/main",
                "sbob/spring-boot/src/main",
                "demos/vulnerable-web-app/src/main",
                "test-support/shared/src/main",
            )
        val suppressPattern = Regex("""@(?:file:)?Suppress\(""")
        val violations = mutableListOf<String>()
        for (relativeRoot in activeMainRoots) {
            val root = repoRoot.resolve(relativeRoot)
            if (!root.exists()) continue
            root
                .walk()
                .filter { it.toString().endsWith(".kt") }
                .forEach { file ->
                    val lines = file.readLines()
                    lines.forEachIndexed { idx, line ->
                        val trimmed = line.trimStart()
                        if (suppressPattern.containsMatchIn(line) && !trimmed.startsWith("//") && !trimmed.startsWith("*")) {
                            if (!hasRationaleInBlock(lines, idx)) {
                                violations += "${repoRoot.relativize(file)}:${idx + 1}: ${line.trim()}"
                            }
                        }
                    }
                }
        }
        assertTrue(
            violations.isEmpty(),
            "Every @Suppress(...) / @file:Suppress(...) in active src/main must include '// SUPPRESSION-RATIONALE: [category] <why>' " +
                "(or in its immediately preceding KDoc/comment/annotation block). Missing (${violations.size}):\n  " +
                violations.sorted().joinToString("\n  "),
        )
    }

    @Test
    fun `MissingUseCall ignoreClass in detekt yml stays minimal and documented`() {
        val repoRoot = findRepoRoot()
        val lines = repoRoot.resolve("config/detekt/detekt.yml").readLines()
        val start = lines.indexOfFirst { it.trim() == "MissingUseCall:" }
        assertTrue(start >= 0, "MissingUseCall section not found in config/detekt/detekt.yml")
        val (entries, violations) = parseAndValidateIgnoreClass(lines, start)
        assertTrue(
            violations.isEmpty(),
            "MissingUseCall.ignoreClass policy violations:\n  " + violations.joinToString("\n  "),
        )
        assertTrue(
            entries.size <= MAX_MISSING_USE_IGNORE_ENTRIES,
            "MissingUseCall.ignoreClass ratchet exceeded ($MAX_MISSING_USE_IGNORE_ENTRIES max, found ${entries.size}). " +
                "Remove dead entries or document why a new domain ownership-transfer class cannot be closed with .use {}.",
        )
    }

    private fun parseAndValidateIgnoreClass(
        lines: List<String>,
        missingUseCallStart: Int,
    ): Pair<List<String>, List<String>> {
        val allowedJdkStreams =
            setOf(
                "java.io.ByteArrayInputStream",
                "java.io.ByteArrayOutputStream",
                "java.io.CharArrayReader",
                "java.io.CharArrayWriter",
                "java.io.StringReader",
                "java.io.StringWriter",
            )
        val entries = mutableListOf<String>()
        val violations = mutableListOf<String>()
        var inIgnoreList = false
        var currentGroupHasComment = false
        for (i in (missingUseCallStart + 1) until lines.size) {
            val trimmed = lines[i].trim()
            if (trimmed == "ignoreClass:") {
                inIgnoreList = true
                continue
            }
            if (!inIgnoreList || trimmed.isEmpty()) continue
            if (trimmed.startsWith("#")) {
                currentGroupHasComment = true
                continue
            }
            if (!trimmed.startsWith("- ")) break
            val className = trimmed.removePrefix("- ").trim().removeSurrounding("\"")
            entries += className
            validateIgnoreClassEntry(className, currentGroupHasComment, allowedJdkStreams, violations)
        }
        return entries to violations
    }

    private fun validateIgnoreClassEntry(
        className: String,
        hasGroupComment: Boolean,
        allowedJdkStreams: Set<String>,
        violations: MutableList<String>,
    ) {
        if (!hasGroupComment) {
            violations += "missing group rationale comment before: $className"
        }
        if (className.contains("NativeArena")) {
            violations += "NativeArena must NEVER be ignored in MissingUseCall: $className"
        }
        if (!className.startsWith("io.mazewall.") && className !in allowedJdkStreams) {
            violations += "unexpected non-Mazewall class in MissingUseCall.ignoreClass: $className"
        }
    }

    private fun hasRationaleInBlock(
        lines: List<String>,
        suppressLineIdx: Int,
    ): Boolean {
        if (hasRationale(lines[suppressLineIdx])) return true
        var idx = suppressLineIdx - 1
        while (idx >= 0) {
            val trimmed = lines[idx].trim()
            val isCommentOrAnnotation =
                trimmed.startsWith("//") ||
                    trimmed.startsWith("/*") ||
                    trimmed.startsWith("*") ||
                    trimmed.startsWith("*/") ||
                    trimmed.startsWith("@")
            if (!isCommentOrAnnotation) return false
            if (hasRationale(trimmed)) return true
            idx--
        }
        return false
    }

    private fun hasRationale(line: String): Boolean {
        val marker = "SUPPRESSION-RATIONALE:"
        val idx = line.indexOf(marker)
        if (idx < 0) return false
        return line.substring(idx + marker.length).trim().isNotEmpty()
    }

    private companion object {
        // Ratchet cap: 6 pure in-memory JDK streams + 105 audited Mazewall domain classes whose
        // ownership transfers out of factories or across ResourceRetirement / field lifetimes.
        const val MAX_MISSING_USE_IGNORE_ENTRIES = 109
    }

    private fun findRepoRoot(): Path {
        var current = Path.of("").toAbsolutePath()
        while (!Files.exists(current.resolve("settings.gradle.kts"))) {
            current = current.parent ?: error("Could not locate repository root (settings.gradle.kts)")
        }
        return current
    }
}
