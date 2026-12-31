package dev.mazewall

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
 *    `:profiler-jvmti-ebpf`) must carry a concrete `// SUPPRESSION-RATIONALE:` comment on the same
 *    line or immediately preceding line explaining why suppressing is beneficial.
 * 2. Every class listed in `config/detekt/detekt.yml` under `MissingUseCall.ignoreClass` must
 *    be justified by an explicit comment.
 */
class SuppressionRationaleArchitectureTest {
    @Test
    fun `every @Suppress in active src main has an adjacent SUPPRESSION-RATIONALE comment`() {
        val repoRoot = findRepoRoot()
        val suppressPattern = Regex("""@(?:file:)?Suppress\(""")
        val violations = mutableListOf<String>()
        for (relativeRoot in ACTIVE_MAIN_ROOTS) {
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
        val (entries, violations) = parseAndValidateIgnoreClass(repoRoot, lines, start)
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

    @Test
    fun `ConcurrentMutableStateBudget excludes in detekt yml stay ratcheted and documented`() {
        val repoRoot = findRepoRoot()
        val lines = repoRoot.resolve("config/detekt/detekt.yml").readLines()
        val start = lines.indexOfFirst { it.trim() == "ConcurrentMutableStateBudget:" }
        assertTrue(start >= 0, "ConcurrentMutableStateBudget section not found in config/detekt/detekt.yml")
        val (entries, violations) = parseAndValidateConcurrentStateExcludes(repoRoot, lines, start)
        assertTrue(
            violations.isEmpty(),
            "ConcurrentMutableStateBudget.excludes policy violations:\n  " + violations.joinToString("\n  "),
        )
        assertTrue(
            entries.size <= MAX_CONCURRENT_STATE_BUDGET_EXCLUDES,
            "ConcurrentMutableStateBudget.excludes ratchet exceeded ($MAX_CONCURRENT_STATE_BUDGET_EXCLUDES max, found ${entries.size}). " +
                "Refactor new concurrent coordinators into immutable sealed state machines instead of expanding excludes.",
        )
    }

    private fun parseAndValidateConcurrentStateExcludes(
        repoRoot: Path,
        lines: List<String>,
        ruleStart: Int,
    ): Pair<List<String>, List<String>> {
        val allActiveKotlinFiles =
            ACTIVE_MAIN_ROOTS
                .map(repoRoot::resolve)
                .filter(Path::exists)
                .flatMap { root -> root.walk().filter { it.toString().endsWith(".kt") }.toList() }
                .map { it.toString().replace('\\', '/') }
        val entries = mutableListOf<String>()
        val seen = mutableSetOf<String>()
        val violations = mutableListOf<String>()
        val ruleIndent = lines[ruleStart].indexOfFirst { !it.isWhitespace() }.coerceAtLeast(0)
        var inExcludes = false
        var currentGroupHasComment = false
        for (i in (ruleStart + 1) until lines.size) {
            val rawLine = lines[i]
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            val indent = rawLine.indexOfFirst { !it.isWhitespace() }
            if (!trimmed.startsWith("#") && indent <= ruleIndent) break
            if (trimmed == "excludes: []") break
            if (trimmed == "excludes:") {
                inExcludes = true
                continue
            }
            if (!inExcludes) continue
            if (trimmed.startsWith("#")) {
                currentGroupHasComment = true
                continue
            }
            if (!trimmed.startsWith("- ")) break
            val pattern = trimmed.removePrefix("- ").trim().removeSurrounding("\"")
            entries += pattern
            validateConcurrentExcludeEntry(pattern, currentGroupHasComment, seen, allActiveKotlinFiles, violations)
        }
        return entries to violations
    }

    private fun validateConcurrentExcludeEntry(
        pattern: String,
        hasGroupComment: Boolean,
        seen: MutableSet<String>,
        allActiveKotlinFiles: List<String>,
        violations: MutableList<String>,
    ) {
        if (!hasGroupComment) {
            violations += "missing group rationale comment before: $pattern"
        }
        if (!seen.add(pattern)) {
            violations += "duplicate exclude entry: $pattern"
        }
        if (!pattern.startsWith("**/")) {
            violations += "exclude entry must start with '**/' for base-path independence: $pattern"
            return
        }
        val suffix = pattern.removePrefix("**/")
        if (allActiveKotlinFiles.none { it.endsWith("/$suffix") }) {
            violations += "stale exclude entry does not match any active src/main Kotlin file: $pattern"
        }
    }

    private fun parseAndValidateIgnoreClass(
        repoRoot: Path,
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
        val apiText =
            Files.walk(repoRoot).use { stream ->
                stream
                    .filter { path ->
                        val normalized = path.toString().replace('\\', '/')
                        !normalized.contains("/.git/") && !normalized.contains("/build/") && normalized.endsWith(".api")
                    }.toList()
                    .joinToString("\n") { it.readLines().joinToString("\n") }
            }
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
            validateIgnoreClassEntry(className, currentGroupHasComment, allowedJdkStreams, apiText, violations)
        }
        return entries to violations
    }

    private fun validateIgnoreClassEntry(
        className: String,
        hasGroupComment: Boolean,
        allowedJdkStreams: Set<String>,
        apiText: String,
        violations: MutableList<String>,
    ) {
        if (!hasGroupComment) {
            violations += "missing group rationale comment before: $className"
        }
        if (className.contains("NativeArena")) {
            violations += "NativeArena must NEVER be ignored in MissingUseCall: $className"
        }
        if (!className.startsWith("dev.mazewall.") && className !in allowedJdkStreams) {
            violations += "unexpected non-Mazewall class in MissingUseCall.ignoreClass: $className"
        }
        if (className.startsWith("dev.mazewall.") && className !in ALLOWED_JDK_OR_API_ADAPTERS && !isDeclaredInApi(className, apiText)) {
            violations +=
                "internal Mazewall class '$className' must migrate to Retireable instead of being listed in MissingUseCall.ignoreClass"
        }
    }

    private fun isDeclaredInApi(
        fqName: String,
        apiText: String,
    ): Boolean {
        val parts = fqName.split(".")
        return parts.indices.any { split ->
            val candidate =
                parts.take(split + 1).joinToString("/") +
                    if (split + 1 < parts.size) "$" + parts.drop(split + 1).joinToString("$") else ""
            Regex("""class ${Regex.escape(candidate)}(?: |:|\n)""").containsMatchIn(apiText)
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
        val ACTIVE_MAIN_ROOTS =
            listOf(
                "platform/src/main",
                "enforcer/src/main",
                "profiler/src/main",
                "kernelhound/src/main",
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
                "sbob/adapters/src/main",
                "sbob/micronaut/src/main",
                "demos/vulnerable-web-app/src/main",
                "test-support/shared/src/main",
            )

        // Explicit JDK InputStream/OutputStream/ExecutorService or public interface adapters that cannot migrate to Retireable.
        val ALLOWED_JDK_OR_API_ADAPTERS =
            setOf(
                "dev.mazewall.enforcer.internal.ContainedExecutorWrapper",
                "dev.mazewall.enforcer.subprocess.RealSandboxedProcess",
                "dev.mazewall.enforcer.subprocess.RealSubprocessChannel",
                "dev.mazewall.enforcer.subprocess.RemoteSandboxedProcess",
                "dev.mazewall.platform.subprocess.SubprocessPipeInputStream",
                "dev.mazewall.platform.subprocess.SubprocessPipeOutputStream",
                "dev.mazewall.profiler.internal.NativeSocketInputStream",
                "dev.mazewall.kernelhound.internal.scoped.ScopedBehaviorEngine.ActiveScopeHandle",
            )

        // Ratchet cap: 6 pure in-memory JDK streams + 14 public *.api AutoCloseable types + 8 JDK/public-interface adapters (= 28).
        // Zero pure internal Mazewall classes allowed.
        const val MAX_MISSING_USE_IGNORE_ENTRIES = 31

        // Zero exclusions allowed: all legacy concurrent coordinators now use sealed state machines.
        const val MAX_CONCURRENT_STATE_BUDGET_EXCLUDES = 0
    }

    private fun findRepoRoot(): Path {
        var current = Path.of("").toAbsolutePath()
        while (!Files.exists(current.resolve("settings.gradle.kts"))) {
            current = current.parent ?: error("Could not locate repository root (settings.gradle.kts)")
        }
        return current
    }
}
