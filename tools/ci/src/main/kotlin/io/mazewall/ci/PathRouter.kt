package io.mazewall.ci

internal enum class RoutingScope(
    val cliValue: String,
) {
    NATIVE_GO("native-go"),
    CONFINED("confined"),
    BASELINE_KERNEL("baseline-kernel"),
    INTEGRATIONS("integrations"),
    ALL("all"),
    ;

    companion object {
        fun fromCliValue(raw: String): RoutingScope? = entries.firstOrNull { it.cliValue == raw }
    }
}

internal enum class BaselineKernelTarget(
    val taskPath: String,
) {
    FULL(":kernelCheck"),
    PROFILER(":profiler:kernelCheck"),
    TESTING(":testing:kernelCheck"),
    PORTALS_WORKER(":portals:worker:kernelCheck"),
    PORTALS_RUNTIME(":portals:runtime:kernelCheck"),
    SBOB_AGENT(":sbob:agent:kernelCheck"),
    SBOB_SPRING_BOOT(":sbob:spring-boot:kernelCheck"),
    SBOB_ADAPTERS(":sbob:adapters:kernelCheck"),
}

internal data class RoutingDecision(
    val runNative: Boolean,
    val runGo: Boolean,
    val runJvmEnricher: Boolean = false,
    val runIgEnricher: Boolean = false,
    val runConfined: Boolean,
    val baselineKernelTasks: List<BaselineKernelTarget>,
    val verifyBaselineResults: Boolean,
    val runBuildLogic: Boolean = true,
    val runSpringDemos: Boolean = true,
    val runDemos: Boolean = true,
    val runConsumers: Boolean = true,
    val runTierE: Boolean = true,
    val reason: String,
) {
    fun githubOutputPairs(scope: RoutingScope): List<Pair<String, String>> =
        when (scope) {
            RoutingScope.NATIVE_GO -> listOf(
                "native" to runNative.toString(),
                "go" to runGo.toString(),
                "jvm_enricher" to runJvmEnricher.toString(),
                "ig_enricher" to runIgEnricher.toString(),
            )
            RoutingScope.CONFINED -> listOf(
                "run" to runConfined.toString(),
            )
            RoutingScope.BASELINE_KERNEL -> {
                val normalized = normalizedBaselineTasks()
                listOf(
                    "run" to normalized.isNotEmpty().toString(),
                    "tasks" to normalized.joinToString(" ") { it.taskPath },
                    "verify_baseline" to verifyBaselineResults.toString(),
                )
            }
            RoutingScope.INTEGRATIONS -> listOf(
                "build_logic" to runBuildLogic.toString(),
                "spring_demos" to runSpringDemos.toString(),
                "demos" to runDemos.toString(),
                "consumers" to runConsumers.toString(),
                "tier_e" to runTierE.toString(),
                "any" to (runBuildLogic || runSpringDemos || runDemos || runConsumers || runTierE).toString(),
            )
            RoutingScope.ALL -> {
                val baselineNormalized = normalizedBaselineTasks()
                listOf(
                    "native_run" to runNative.toString(),
                    "go_run" to runGo.toString(),
                    "jvm_enricher_run" to runJvmEnricher.toString(),
                    "ig_enricher_run" to runIgEnricher.toString(),
                    "confined_run" to runConfined.toString(),
                    "baseline_run" to baselineNormalized.isNotEmpty().toString(),
                    "baseline_tasks" to baselineNormalized.joinToString(" ") { it.taskPath },
                    "baseline_verify" to verifyBaselineResults.toString(),
                    "integrations_build_logic" to runBuildLogic.toString(),
                    "integrations_spring_demos" to runSpringDemos.toString(),
                    "integrations_demos" to runDemos.toString(),
                    "integrations_consumers" to runConsumers.toString(),
                    "integrations_tier_e" to runTierE.toString(),
                    "integrations_any" to (runBuildLogic || runSpringDemos || runDemos || runConsumers || runTierE).toString(),
                )
            }
        }

    fun summaryLine(scope: RoutingScope): String =
        when (scope) {
            RoutingScope.NATIVE_GO ->
                "Detected native=$runNative, go=$runGo, jvm_enricher=$runJvmEnricher, ig_enricher=$runIgEnricher ($reason)"
            RoutingScope.CONFINED ->
                "Detected confined helper target state: run=$runConfined ($reason)"
            RoutingScope.BASELINE_KERNEL -> {
                val normalized = normalizedBaselineTasks()
                val tasksStr = normalized.joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "Detected baseline kernel targets: run=${normalized.isNotEmpty()}, tasks=$tasksStr, verify_baseline=$verifyBaselineResults ($reason)"
            }
            RoutingScope.INTEGRATIONS ->
                "Detected integration targets: build_logic=$runBuildLogic, spring_demos=$runSpringDemos, demos=$runDemos, consumers=$runConsumers, tier_e=$runTierE ($reason)"
            RoutingScope.ALL -> {
                val baselineStr = normalizedBaselineTasks().joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "CI plan ($reason): native=$runNative, go=$runGo, jvm_enricher=$runJvmEnricher, ig_enricher=$runIgEnricher, confined=$runConfined, baseline=[$baselineStr], integrations=(build_logic=$runBuildLogic, spring_demos=$runSpringDemos, demos=$runDemos, consumers=$runConsumers, tier_e=$runTierE)"
            }
        }

    private fun normalizedBaselineTasks(): List<BaselineKernelTarget> =
        if (BaselineKernelTarget.FULL in baselineKernelTasks) {
            listOf(BaselineKernelTarget.FULL)
        } else {
            baselineKernelTasks
        }
}

internal object PathRouter {
    private val CI_TOOLING_TRIGGER_PREFIXES = listOf(
        ".github/actions/",
        "tools/ci/gradle/",
    )

    private val CI_TOOLING_TRIGGER_EXACT = setOf(
        ".github/workflows/ci.yml",
        "tools/ci/src/main/kotlin/io/mazewall/ci/CiMain.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/GitDiff.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/GitProcess.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/PathRouter.kt",
        "tools/ci/build.gradle.kts",
        "tools/ci/settings.gradle.kts",
    )

    private val CI_TOOL_SAFE_SKIP_PREFIXES = listOf(
        "tools/ci/src/test/",
    )

    private val CI_TOOL_SAFE_SKIP_EXACT = setOf(
        ".github/workflows/cache-cleanup.yml",
        ".github/workflows/ci-perf-report.yml",
        ".github/workflows/nightly-ecosystem.yml",
        ".github/workflows/nightly-mutation.yml",
        ".github/workflows/nightly-snapshot.yml",
        ".github/workflows/security-scanners.yml",
        "tools/ci/src/main/kotlin/io/mazewall/ci/MasterCachePruner.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/PerfReporter.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/SecurityCheck.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/WorkflowValidator.kt",
        "tools/ci/src/main/kotlin/io/mazewall/ci/GhClient.kt",
    )

    private const val GO_TRIGGER_PREFIX = "profiler/hotspot-agentless/"
    private const val ENRICHER_CORE_TRIGGER_PREFIX = "profiler/enricher-core/"
    private const val JVM_ENRICHER_TRIGGER_PREFIX = "profiler/jvm-enricher/"
    private const val IG_ENRICHER_TRIGGER_PREFIX = "profiler/ig-enricher/"

    private val PROFILER_GO_AND_ENRICHER_PREFIXES = listOf(
        GO_TRIGGER_PREFIX,
        ENRICHER_CORE_TRIGGER_PREFIX,
        JVM_ENRICHER_TRIGGER_PREFIX,
        IG_ENRICHER_TRIGGER_PREFIX,
    )

    private val DOCS_AND_AGENTS_PREFIXES = listOf(
        "docs/",
        ".agents/",
    )

    private val COMMON_NON_KERNEL_PREFIXES = listOf(
        "demos/",
        "integrations/",
        "detekt-rules/",
        "config/",
        "tests/",
    )

    private val SBOB_KERNEL_TARGETS = listOf(
        BaselineKernelTarget.SBOB_AGENT,
        BaselineKernelTarget.SBOB_SPRING_BOOT,
        BaselineKernelTarget.SBOB_ADAPTERS,
    )

    private val SBOB_KERNEL_MODULE_PREFIXES = listOf(
        "sbob/annotations/",
        "sbob/core/",
        "sbob/runtime/",
        "sbob/agent/",
        "sbob/spring-boot/",
        "sbob/adapters/",
        "sbob/micronaut/",
    )

    private val INTEGRATIONS_SAFE_SKIP_PREFIXES =
        DOCS_AND_AGENTS_PREFIXES +
            listOf("infra/", "scripts/") +
            PROFILER_GO_AND_ENRICHER_PREFIXES

    private val PUBLISH_ONLY_EXACT = setOf(
        ".github/workflows/_publish-preview.yml",
        ".github/workflows/_release-sbob-cli.yml",
    )

    private val NATIVE_TRIGGER_PREFIXES = listOf(
        "enforcer/native/",
        "profiler/native/",
        "profiler/src/main/kotlin/io/mazewall/profiler/internal/stackslot/",
        "profiler-jvmti-ebpf/native/",
        "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/",
    )

    private val NATIVE_TRIGGER_EXACT = setOf(
        "platform/src/main/java/io/mazewall/ffi/internal/LiveStackBootstrap.java",
        "platform/src/main/java/io/mazewall/ffi/internal/ProductionDeploymentVerifier.java",
    )

    private val SHARED_CORE_PREFIXES = listOf(
        "platform/",
        "test-support/shared/",
        "test-support/native-fixtures/",
        "enforcer/native/include/",
        "build-logic/",
        "gradle/",
    )

    private val ROOT_BUILD_FILES_EXACT = setOf(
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

    private val CONFINED_SAFE_SKIP_PREFIXES =
        DOCS_AND_AGENTS_PREFIXES +
            COMMON_NON_KERNEL_PREFIXES +
            listOf(
                "portals/",
                "profiler/",
                "testing/",
                "profiler-jvmti-ebpf/",
                "test-support/containers/",
                "sbob/",
            )

    private val BASELINE_KERNEL_SAFE_SKIP_PREFIXES =
        DOCS_AND_AGENTS_PREFIXES +
            COMMON_NON_KERNEL_PREFIXES +
            listOf(
                "portals/codegen/",
                "profiler-jvmti-ebpf/",
                "sbob/",
            ) +
            PROFILER_GO_AND_ENRICHER_PREFIXES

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
        "jbang-catalog.json",
    )

    fun classify(diff: PrDiffResult): RoutingDecision =
        when (diff) {
            is PrDiffResult.FailClosed -> RoutingDecision(
                runNative = true,
                runGo = true,
                runJvmEnricher = true,
                runIgEnricher = true,
                runConfined = true,
                baselineKernelTasks = listOf(BaselineKernelTarget.FULL),
                verifyBaselineResults = true,
                reason = diff.reason,
            )
            is PrDiffResult.Verified -> classifyVerifiedPaths(diff.paths)
        }

    fun classifyPaths(paths: Iterable<String>): RoutingDecision = classifyVerifiedPaths(paths.toList())

    private fun classifyVerifiedPaths(paths: List<String>): RoutingDecision {
        var runNative = false
        var runGo = false
        var runJvmEnricher = false
        var runIgEnricher = false
        var runConfined = false
        var runBuildLogic = false
        var runSpringDemos = false
        var runDemos = false
        var runConsumers = false
        var runTierE = false
        val baselineSet = linkedSetOf<BaselineKernelTarget>()

        for (rawPath in paths) {
            if (GitDiff.isMalformedPath(rawPath)) {
                return RoutingDecision(
                    runNative = true,
                    runGo = true,
                    runJvmEnricher = true,
                    runIgEnricher = true,
                    runConfined = true,
                    baselineKernelTasks = listOf(BaselineKernelTarget.FULL),
                    verifyBaselineResults = true,
                    runBuildLogic = true,
                    runSpringDemos = true,
                    runDemos = true,
                    runConsumers = true,
                    runTierE = true,
                    reason = "malformed changed path",
                )
            }

            if (isCiToolingTrigger(rawPath)) {
                runNative = true
                runGo = true
                runJvmEnricher = true
                runIgEnricher = true
                runConfined = true
                runBuildLogic = true
                runSpringDemos = true
                runDemos = true
                runConsumers = true
                runTierE = true
                baselineSet.add(BaselineKernelTarget.FULL)
                continue
            }

            if (rawPath in PUBLISH_ONLY_EXACT || isCiToolSafeSkip(rawPath) || isNonSourceMarkdown(rawPath)) {
                continue
            }

            if (rawPath in NATIVE_TRIGGER_EXACT || NATIVE_TRIGGER_PREFIXES.any(rawPath::startsWith)) {
                runNative = true
            }
            if (rawPath.startsWith(GO_TRIGGER_PREFIX)) {
                runGo = true
            }
            if (rawPath.startsWith(ENRICHER_CORE_TRIGGER_PREFIX)) {
                runJvmEnricher = true
                runIgEnricher = true
            }
            if (rawPath.startsWith(JVM_ENRICHER_TRIGGER_PREFIX)) {
                runJvmEnricher = true
            }
            if (rawPath.startsWith(IG_ENRICHER_TRIGGER_PREFIX)) {
                runIgEnricher = true
            }

            baselineSet.addAll(classifyBaselineKernelPath(rawPath))
            val integrationsFlags = classifyIntegrationsPath(rawPath)
            runBuildLogic = runBuildLogic || integrationsFlags.buildLogic
            runSpringDemos = runSpringDemos || integrationsFlags.springDemos
            runDemos = runDemos || integrationsFlags.demos
            runConsumers = runConsumers || integrationsFlags.consumers
            runTierE = runTierE || integrationsFlags.tierE

            if (triggersConfined(rawPath)) {
                runConfined = true
            }
        }

        val orderedBaseline =
            if (BaselineKernelTarget.FULL in baselineSet) {
                listOf(BaselineKernelTarget.FULL)
            } else {
                BaselineKernelTarget.entries.filter { it in baselineSet }
            }
        val reason = "classified ${paths.size} changed path(s)"
        return RoutingDecision(
            runNative = runNative,
            runGo = runGo,
            runJvmEnricher = runJvmEnricher,
            runIgEnricher = runIgEnricher,
            runConfined = runConfined,
            baselineKernelTasks = orderedBaseline,
            verifyBaselineResults = BaselineKernelTarget.FULL in orderedBaseline,
            runBuildLogic = runBuildLogic,
            runSpringDemos = runSpringDemos,
            runDemos = runDemos,
            runConsumers = runConsumers,
            runTierE = runTierE,
            reason = reason,
        )
    }

    private data class IntegrationsFlags(
        val buildLogic: Boolean,
        val springDemos: Boolean,
        val demos: Boolean,
        val consumers: Boolean,
        val tierE: Boolean,
    )

    private fun classifyIntegrationsPath(path: String): IntegrationsFlags {
        if (path == "gradlew" || path == "gradlew.bat" || path.startsWith("gradle/")) {
            return IntegrationsFlags(buildLogic = true, springDemos = true, demos = false, consumers = false, tierE = true)
        }
        if (path.startsWith("build-logic/")) {
            return IntegrationsFlags(buildLogic = true, springDemos = true, demos = false, consumers = false, tierE = true)
        }
        if (path.startsWith("sbob/schema/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = true, demos = false, consumers = false, tierE = false)
        }
        if (
            path in ROOT_BUILD_FILES_EXACT ||
            path.startsWith("detekt-rules/") ||
            path.startsWith("config/") ||
            path.startsWith("enforcer/native/include/") ||
            path.startsWith("platform/") ||
            ENFORCER_PREFIXES.any(path::startsWith) ||
            path.startsWith("test-support/") ||
            isKotlinProfilerPath(path)
        ) {
            return IntegrationsFlags(buildLogic = false, springDemos = true, demos = false, consumers = false, tierE = true)
        }
        if (path.startsWith("testing/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = false, demos = true, consumers = true, tierE = false)
        }
        if (path.startsWith("profiler-jvmti-ebpf/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = false, demos = false, consumers = false, tierE = true)
        }
        if (path.startsWith("demos/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = false, demos = true, consumers = false, tierE = false)
        }
        if (path.startsWith("portals/") || path.startsWith("integrations/spring/") || path.startsWith("sbob/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = true, demos = false, consumers = false, tierE = false)
        }
        if (path.startsWith("tests/consumers/sbob-plugin/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = true, demos = false, consumers = false, tierE = false)
        }
        if (path.startsWith("tests/consumers/") || path.startsWith("tests/repository/")) {
            return IntegrationsFlags(buildLogic = false, springDemos = false, demos = false, consumers = true, tierE = false)
        }
        if (
            path in SAFE_SKIP_EXACT ||
            INTEGRATIONS_SAFE_SKIP_PREFIXES.any(path::startsWith)
        ) {
            return IntegrationsFlags(buildLogic = false, springDemos = false, demos = false, consumers = false, tierE = false)
        }
        return IntegrationsFlags(buildLogic = true, springDemos = true, demos = true, consumers = true, tierE = true)
    }

    private fun isKotlinProfilerPath(path: String): Boolean = path.startsWith("profiler/") && PROFILER_GO_AND_ENRICHER_PREFIXES.none(path::startsWith)

    private fun isProfilerKernelPath(path: String): Boolean =
        path == "profiler-jvmti-ebpf/native/tests/TierEAllTargetWorkload.java" ||
            path.startsWith("test-support/containers/") ||
            isKotlinProfilerPath(path)

    private fun isPortalsKernelPath(path: String): Boolean =
        path.startsWith("portals/worker/") ||
            path.startsWith("portals/runtime/") ||
            path in PORTALS_RUNTIME_EXACT

    private fun isSbobKernelPath(path: String): Boolean = SBOB_KERNEL_MODULE_PREFIXES.any(path::startsWith)

    private fun classifyBaselineKernelPath(path: String): Collection<BaselineKernelTarget> {
        if (
            path in ROOT_BUILD_FILES_EXACT ||
            SHARED_CORE_PREFIXES.any(path::startsWith) ||
            ENFORCER_PREFIXES.any(path::startsWith) ||
            path.startsWith("infra/dev/") ||
            path.startsWith("scripts/")
        ) {
            return listOf(BaselineKernelTarget.FULL)
        }
        if (path.startsWith("sbob/schema/")) {
            return listOf(BaselineKernelTarget.PROFILER, BaselineKernelTarget.TESTING) + SBOB_KERNEL_TARGETS
        }
        if (path.startsWith("testing/")) {
            return listOf(BaselineKernelTarget.TESTING)
        }
        if (isProfilerKernelPath(path)) {
            return listOf(BaselineKernelTarget.PROFILER, BaselineKernelTarget.TESTING)
        }
        if (isPortalsKernelPath(path)) {
            return listOf(BaselineKernelTarget.PORTALS_WORKER, BaselineKernelTarget.PORTALS_RUNTIME)
        }
        if (isSbobKernelPath(path)) {
            return SBOB_KERNEL_TARGETS
        }
        if (path in SAFE_SKIP_EXACT || BASELINE_KERNEL_SAFE_SKIP_PREFIXES.any(path::startsWith)) {
            return emptyList()
        }
        return listOf(BaselineKernelTarget.FULL)
    }

    private fun isCiToolingTrigger(path: String): Boolean {
        if (path in CI_TOOLING_TRIGGER_EXACT || CI_TOOLING_TRIGGER_PREFIXES.any(path::startsWith)) {
            return true
        }
        val underToolsCi = path.removePrefix("tools/ci/")
        return underToolsCi != path && "/" !in underToolsCi && underToolsCi.endsWith(".lockfile")
    }

    private fun isCiToolSafeSkip(path: String): Boolean = path in CI_TOOL_SAFE_SKIP_EXACT || CI_TOOL_SAFE_SKIP_PREFIXES.any(path::startsWith)

    private fun isNonSourceMarkdown(path: String): Boolean = path.endsWith(".md") && "/src/" !in "/$path"

    private fun triggersConfined(path: String): Boolean {
        if (path in NATIVE_TRIGGER_EXACT ||
            ENFORCER_PREFIXES.any(path::startsWith)
        ) {
            return true
        }
        if (path in SAFE_SKIP_EXACT || CONFINED_SAFE_SKIP_PREFIXES.any(path::startsWith)) {
            return false
        }
        return true
    }
}
