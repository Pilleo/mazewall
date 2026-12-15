package io.mazewall.ci

internal enum class RoutingScope(
    val cliValue: String,
) {
    NATIVE_GO("native-go"),
    MUTATION("mutation"),
    CONFINED("confined"),
    ;

    companion object {
        fun fromCliValue(raw: String): RoutingScope? = entries.firstOrNull { it.cliValue == raw }
    }
}

internal enum class PitModule(
    val taskPath: String,
) {
    PLATFORM(":platform:pitest"),
    ENFORCER(":enforcer:pitest"),
    PROFILER(":profiler:pitest"),
    PORTALS_RUNTIME(":portals:runtime:pitest"),
}

internal data class RoutingDecision(
    val runNative: Boolean,
    val runGo: Boolean,
    val runConfined: Boolean,
    val mutationTasks: List<PitModule>,
    val reason: String,
) {
    fun githubOutputPairs(scope: RoutingScope): List<Pair<String, String>> =
        when (scope) {
            RoutingScope.NATIVE_GO -> listOf(
                "native" to runNative.toString(),
                "go" to runGo.toString(),
            )
            RoutingScope.MUTATION -> listOf(
                "run" to mutationTasks.isNotEmpty().toString(),
                "tasks" to mutationTasks.joinToString(" ") { it.taskPath },
            )
            RoutingScope.CONFINED -> listOf(
                "run" to runConfined.toString(),
            )
        }

    fun summaryLine(scope: RoutingScope): String =
        when (scope) {
            RoutingScope.NATIVE_GO ->
                "Detected native=$runNative, go=$runGo ($reason)"
            RoutingScope.MUTATION -> {
                val tasksStr = mutationTasks.joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "Detected mutation targets: run=${mutationTasks.isNotEmpty()}, tasks=$tasksStr ($reason)"
            }
            RoutingScope.CONFINED ->
                "Detected confined helper target state: run=$runConfined ($reason)"
        }
}

internal object PathRouter {
    private val CI_TOOLING_TRIGGER_PREFIXES = listOf(
        "tools/ci/",
        ".github/actions/",
    )

    private val CI_TOOLING_TRIGGER_EXACT = setOf(
        ".github/workflows/ci.yml",
    )

    private val PUBLISH_ONLY_EXACT = setOf(
        ".github/workflows/_publish-preview.yml",
    )

    private val NATIVE_TRIGGER_PREFIXES = listOf(
        "profiler/native/",
    )

    private val NATIVE_TRIGGER_EXACT = setOf(
        "platform/src/main/java/io/mazewall/ffi/internal/LiveStackBootstrap.java",
        "platform/src/main/java/io/mazewall/ffi/internal/ProductionDeploymentVerifier.java",
    )

    private const val GO_TRIGGER_PREFIX = "profiler/hotspot-agentless/"

    private val MUTATION_ALL_PREFIXES = listOf(
        "platform/",
        "test-support/shared/",
        "test-support/native-fixtures/",
        "profiler/native/include/",
        "build-logic/",
        "gradle/",
    )

    private val MUTATION_ALL_EXACT = setOf(
        "build.gradle.kts",
        "settings.gradle.kts",
        "gradle.properties",
        "gradle.lockfile",
        "settings-gradle.lockfile",
        "gradlew",
        "gradlew.bat",
    )

    private val ENFORCER_PREFIXES = listOf(
        "enforcer/",
        "test-support/enforcer-fixtures/",
    )

    private val PORTALS_RUNTIME_EXACT = setOf(
        "portals/build.gradle.kts",
        "portals/gradle.lockfile",
    )

    private val MUTATION_SAFE_SKIP_PREFIXES = listOf(
        "docs/",
        ".agents/",
        "demos/",
        "integrations/spring/",
        "detekt-rules/",
        "config/",
        "infra/",
        "tests/",
        "portals/codegen/",
        "portals/worker/",
        "profiler/hotspot-agentless/",
        "profiler/native/",
        "scripts/",
    )

    private val CONFINED_SAFE_SKIP_PREFIXES = listOf(
        "docs/",
        ".agents/",
        "demos/",
        "integrations/",
        "detekt-rules/",
        "config/",
        "tests/",
        "portals/",
        "profiler/",
        "test-support/containers/",
    )

    private val SAFE_SKIP_EXACT = setOf(
        ".github/dependabot.yml",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
        "LICENSE",
        "README.md",
        "GETTING_STARTED.md",
        "SECURITY.md",
        "AGENTS.md",
        "CLAUDE.md",
    )

    fun classify(diff: PrDiffResult): RoutingDecision =
        when (diff) {
            is PrDiffResult.FailClosed -> RoutingDecision(
                runNative = true,
                runGo = true,
                runConfined = true,
                mutationTasks = PitModule.entries,
                reason = diff.reason,
            )
            is PrDiffResult.Verified -> classifyVerifiedPaths(diff.paths)
        }

    fun classifyPaths(paths: Iterable<String>): RoutingDecision = classifyVerifiedPaths(paths.toList())

    private fun classifyVerifiedPaths(paths: List<String>): RoutingDecision {
        var runNative = false
        var runGo = false
        var runConfined = false
        val pitSet = linkedSetOf<PitModule>()

        for (rawPath in paths) {
            if (GitDiff.isMalformedPath(rawPath)) {
                return RoutingDecision(
                    runNative = true,
                    runGo = true,
                    runConfined = true,
                    mutationTasks = PitModule.entries,
                    reason = "malformed changed path",
                )
            }

            if (isCiToolingTrigger(rawPath)) {
                runNative = true
                runGo = true
                runConfined = true
                pitSet.addAll(PitModule.entries)
                continue
            }

            if (rawPath in PUBLISH_ONLY_EXACT) {
                continue
            }

            if (rawPath in NATIVE_TRIGGER_EXACT || NATIVE_TRIGGER_PREFIXES.any(rawPath::startsWith)) {
                runNative = true
            }
            if (rawPath.startsWith(GO_TRIGGER_PREFIX)) {
                runGo = true
            }

            pitSet.addAll(classifyMutationPath(rawPath))

            if (triggersConfined(rawPath)) {
                runConfined = true
            }
        }

        val orderedMutation = PitModule.entries.filter { it in pitSet }
        val reason = "classified ${paths.size} changed path(s)"
        return RoutingDecision(
            runNative = runNative,
            runGo = runGo,
            runConfined = runConfined,
            mutationTasks = orderedMutation,
            reason = reason,
        )
    }

    private fun isCiToolingTrigger(path: String): Boolean = path in CI_TOOLING_TRIGGER_EXACT || CI_TOOLING_TRIGGER_PREFIXES.any(path::startsWith)

    private fun isRootMarkdown(path: String): Boolean = "/" !in path && path.endsWith(".md")

    private fun classifyMutationPath(path: String): Collection<PitModule> {
        if (path in MUTATION_ALL_EXACT || MUTATION_ALL_PREFIXES.any(path::startsWith)) {
            return PitModule.entries
        }
        if (ENFORCER_PREFIXES.any(path::startsWith)) {
            return listOf(PitModule.ENFORCER, PitModule.PROFILER, PitModule.PORTALS_RUNTIME)
        }
        if (
            path == "profiler/native/tests/TierEAllTargetWorkload.java" ||
            path.startsWith("test-support/containers/") ||
            (path.startsWith("profiler/") && !path.startsWith("profiler/hotspot-agentless/") && !path.startsWith("profiler/native/"))
        ) {
            return listOf(PitModule.PROFILER)
        }
        if (path.startsWith("portals/runtime/") || path in PORTALS_RUNTIME_EXACT) {
            return listOf(PitModule.PORTALS_RUNTIME)
        }
        if (path in SAFE_SKIP_EXACT || MUTATION_SAFE_SKIP_PREFIXES.any(path::startsWith) || isRootMarkdown(path)) {
            return emptyList()
        }
        return PitModule.entries
    }

    private fun triggersConfined(path: String): Boolean {
        if (path.startsWith("profiler/native/include/")) {
            return true
        }
        if (path in SAFE_SKIP_EXACT || CONFINED_SAFE_SKIP_PREFIXES.any(path::startsWith) || isRootMarkdown(path)) {
            return false
        }
        return true
    }
}
