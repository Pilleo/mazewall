package io.mazewall.ci

internal enum class RoutingScope(
    val cliValue: String,
) {
    NATIVE_GO("native-go"),
    MUTATION("mutation"),
    CONFINED("confined"),
    BASELINE_KERNEL("baseline-kernel"),
    INTEGRATIONS("integrations"),
    ALL("all"),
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
    PORTALS_WORKER(":portals:worker:pitest"),
    PORTALS_CODEGEN(":portals:codegen:pitest"),
    SBOB_SCHEMA(":sbob:schema:pitest"),
    SBOB_CORE(":sbob:core:pitest"),
    SBOB_GRAALVM_FEATURE(":sbob:graalvm-feature:pitest"),
    SBOB_CLI(":sbob:cli:pitest"),
    SBOB_GRADLE_PLUGIN(":sbob:gradle-plugin:pitest"),
    SBOB_RUNTIME(":sbob:runtime:pitest"),
    SBOB_AGENT(":sbob:agent:pitest"),
    SBOB_SPRING_BOOT(":sbob:spring-boot:pitest"),
    SPRING_INTEGRATION(":integrations:spring:mazewall-spring-boot:pitest"),
}

internal enum class BaselineKernelTarget(
    val taskPath: String,
) {
    FULL(":kernelCheck"),
    PROFILER(":profiler:kernelCheck"),
    PORTALS_WORKER(":portals:worker:kernelCheck"),
    PORTALS_RUNTIME(":portals:runtime:kernelCheck"),
    SBOB_AGENT(":sbob:agent:kernelCheck"),
    SBOB_SPRING_BOOT(":sbob:spring-boot:kernelCheck"),
}

internal data class RoutingDecision(
    val runNative: Boolean,
    val runGo: Boolean,
    val runJvmEnricher: Boolean = false,
    val runConfined: Boolean,
    val mutationTasks: List<PitModule>,
    val baselineKernelTasks: List<BaselineKernelTarget>,
    val verifyBaselineResults: Boolean,
    val runBuildLogic: Boolean = true,
    val runToolsCi: Boolean = true,
    val runSpringDemos: Boolean = true,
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
            )
            RoutingScope.MUTATION -> listOf(
                "run" to mutationTasks.isNotEmpty().toString(),
                "tasks" to mutationTasks.joinToString(" ") { it.taskPath },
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
                "tools_ci" to runToolsCi.toString(),
                "spring_demos" to runSpringDemos.toString(),
                "consumers" to runConsumers.toString(),
                "tier_e" to runTierE.toString(),
                "any" to (runBuildLogic || runToolsCi || runSpringDemos || runConsumers || runTierE).toString(),
            )
            RoutingScope.ALL -> {
                val baselineNormalized = normalizedBaselineTasks()
                listOf(
                    "native_run" to runNative.toString(),
                    "go_run" to runGo.toString(),
                    "jvm_enricher_run" to runJvmEnricher.toString(),
                    "mutation_run" to mutationTasks.isNotEmpty().toString(),
                    "mutation_tasks" to mutationTasks.joinToString(" ") { it.taskPath },
                    "confined_run" to runConfined.toString(),
                    "baseline_run" to baselineNormalized.isNotEmpty().toString(),
                    "baseline_tasks" to baselineNormalized.joinToString(" ") { it.taskPath },
                    "baseline_verify" to verifyBaselineResults.toString(),
                    "integrations_build_logic" to runBuildLogic.toString(),
                    "integrations_tools_ci" to runToolsCi.toString(),
                    "integrations_spring_demos" to runSpringDemos.toString(),
                    "integrations_consumers" to runConsumers.toString(),
                    "integrations_tier_e" to runTierE.toString(),
                    "integrations_any" to (runBuildLogic || runToolsCi || runSpringDemos || runConsumers || runTierE).toString(),
                )
            }
        }

    fun summaryLine(scope: RoutingScope): String =
        when (scope) {
            RoutingScope.NATIVE_GO ->
                "Detected native=$runNative, go=$runGo, jvm_enricher=$runJvmEnricher ($reason)"
            RoutingScope.MUTATION -> {
                val tasksStr = mutationTasks.joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "Detected mutation targets: run=${mutationTasks.isNotEmpty()}, tasks=$tasksStr ($reason)"
            }
            RoutingScope.CONFINED ->
                "Detected confined helper target state: run=$runConfined ($reason)"
            RoutingScope.BASELINE_KERNEL -> {
                val normalized = normalizedBaselineTasks()
                val tasksStr = normalized.joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "Detected baseline kernel targets: run=${normalized.isNotEmpty()}, tasks=$tasksStr, verify_baseline=$verifyBaselineResults ($reason)"
            }
            RoutingScope.INTEGRATIONS ->
                "Detected integration targets: build_logic=$runBuildLogic, tools_ci=$runToolsCi, spring_demos=$runSpringDemos, consumers=$runConsumers, tier_e=$runTierE ($reason)"
            RoutingScope.ALL -> {
                val baselineStr = normalizedBaselineTasks().joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                val mutationStr = mutationTasks.joinToString(" ") { it.taskPath }.ifEmpty { "<none>" }
                "CI plan ($reason): native=$runNative, go=$runGo, jvm_enricher=$runJvmEnricher, confined=$runConfined, baseline=[$baselineStr], mutation=[$mutationStr], integrations=(build_logic=$runBuildLogic, tools_ci=$runToolsCi, spring_demos=$runSpringDemos, consumers=$runConsumers, tier_e=$runTierE)"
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
        "tools/ci/",
        ".github/actions/",
    )

    private val CI_TOOLING_TRIGGER_EXACT = setOf(
        ".github/workflows/ci.yml",
        ".github/workflows/cache-cleanup.yml",
        ".github/workflows/ci-perf-report.yml",
    )

    private val INTEGRATIONS_SAFE_SKIP_PREFIXES = listOf(
        "docs/",
        ".agents/",
        "infra/",
        "scripts/",
        "profiler/hotspot-agentless/",
        "profiler/jvm-enricher/",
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
    private const val JVM_ENRICHER_TRIGGER_PREFIX = "profiler/jvm-enricher/"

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
        "sbob/schema/",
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
        "detekt-rules/",
        "config/",
        "infra/",
        "tests/",
        "profiler/hotspot-agentless/",
        "profiler/jvm-enricher/",
        "profiler/native/",
        "profiler-tier-e/",
        "scripts/",
        "sbob/",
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
        "profiler-tier-e/",
        "test-support/containers/",
        "sbob/",
    )

    private val BASELINE_KERNEL_SAFE_SKIP_PREFIXES = listOf(
        "docs/",
        ".agents/",
        "demos/",
        "integrations/",
        "detekt-rules/",
        "config/",
        "tests/",
        "portals/codegen/",
        "profiler/hotspot-agentless/",
        "profiler/jvm-enricher/",
        "profiler/native/",
        "profiler-tier-e/",
        "sbob/",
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
                runJvmEnricher = true,
                runConfined = true,
                mutationTasks = PitModule.entries,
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
        var runConfined = false
        var runBuildLogic = false
        var runToolsCi = false
        var runSpringDemos = false
        var runConsumers = false
        var runTierE = false
        val pitSet = linkedSetOf<PitModule>()
        val baselineSet = linkedSetOf<BaselineKernelTarget>()

        for (rawPath in paths) {
            if (GitDiff.isMalformedPath(rawPath)) {
                return RoutingDecision(
                    runNative = true,
                    runGo = true,
                    runJvmEnricher = true,
                    runConfined = true,
                    mutationTasks = PitModule.entries,
                    baselineKernelTasks = listOf(BaselineKernelTarget.FULL),
                    verifyBaselineResults = true,
                    runBuildLogic = true,
                    runToolsCi = true,
                    runSpringDemos = true,
                    runConsumers = true,
                    runTierE = true,
                    reason = "malformed changed path",
                )
            }

            if (isCiToolingTrigger(rawPath)) {
                runNative = true
                runGo = true
                runJvmEnricher = true
                runConfined = true
                runBuildLogic = true
                runToolsCi = true
                runSpringDemos = true
                runConsumers = true
                runTierE = true
                pitSet.addAll(PitModule.entries)
                baselineSet.add(BaselineKernelTarget.FULL)
                continue
            }

            if (rawPath in PUBLISH_ONLY_EXACT || isNonSourceMarkdown(rawPath)) {
                continue
            }

            if (rawPath in NATIVE_TRIGGER_EXACT || NATIVE_TRIGGER_PREFIXES.any(rawPath::startsWith)) {
                runNative = true
            }
            if (rawPath.startsWith(GO_TRIGGER_PREFIX)) {
                runGo = true
            }
            if (rawPath.startsWith(JVM_ENRICHER_TRIGGER_PREFIX)) {
                runJvmEnricher = true
            }

            pitSet.addAll(classifyMutationPath(rawPath))
            baselineSet.addAll(classifyBaselineKernelPath(rawPath))
            val integrationsFlags = classifyIntegrationsPath(rawPath)
            runBuildLogic = runBuildLogic || integrationsFlags.buildLogic
            runToolsCi = runToolsCi || integrationsFlags.toolsCi
            runSpringDemos = runSpringDemos || integrationsFlags.springDemos
            runConsumers = runConsumers || integrationsFlags.consumers
            runTierE = runTierE || integrationsFlags.tierE

            if (triggersConfined(rawPath)) {
                runConfined = true
            }
        }

        val orderedMutation = PitModule.entries.filter { it in pitSet }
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
            runConfined = runConfined,
            mutationTasks = orderedMutation,
            baselineKernelTasks = orderedBaseline,
            verifyBaselineResults = BaselineKernelTarget.FULL in orderedBaseline,
            runBuildLogic = runBuildLogic,
            runToolsCi = runToolsCi,
            runSpringDemos = runSpringDemos,
            runConsumers = runConsumers,
            runTierE = runTierE,
            reason = reason,
        )
    }

    private data class IntegrationsFlags(
        val buildLogic: Boolean,
        val toolsCi: Boolean,
        val springDemos: Boolean,
        val consumers: Boolean,
        val tierE: Boolean,
    )

    private fun classifyIntegrationsPath(path: String): IntegrationsFlags {
        if (path == "gradlew" || path == "gradlew.bat" || path.startsWith("gradle/")) {
            return IntegrationsFlags(buildLogic = true, toolsCi = true, springDemos = true, consumers = true, tierE = true)
        }
        if (path.startsWith("build-logic/")) {
            return IntegrationsFlags(buildLogic = true, toolsCi = false, springDemos = true, consumers = true, tierE = true)
        }
        if (
            path in MUTATION_ALL_EXACT ||
            path.startsWith("detekt-rules/") ||
            path.startsWith("config/") ||
            path.startsWith("profiler/native/include/") ||
            path.startsWith("platform/") ||
            ENFORCER_PREFIXES.any(path::startsWith) ||
            path.startsWith("test-support/") ||
            isKotlinProfilerPath(path)
        ) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = true, consumers = true, tierE = true)
        }
        if (path.startsWith("profiler-tier-e/") || path.startsWith("profiler/native/")) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = false, consumers = false, tierE = true)
        }
        if (path.startsWith("portals/") || path.startsWith("integrations/spring/") || path.startsWith("demos/") || path.startsWith("sbob/")) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = true, consumers = false, tierE = false)
        }
        if (path.startsWith("tests/consumers/sbob-plugin/")) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = true, consumers = false, tierE = false)
        }
        if (path.startsWith("tests/consumers/") || path.startsWith("tests/repository/")) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = false, consumers = true, tierE = false)
        }
        if (
            path in SAFE_SKIP_EXACT ||
            INTEGRATIONS_SAFE_SKIP_PREFIXES.any(path::startsWith)
        ) {
            return IntegrationsFlags(buildLogic = false, toolsCi = false, springDemos = false, consumers = false, tierE = false)
        }
        return IntegrationsFlags(buildLogic = true, toolsCi = true, springDemos = true, consumers = true, tierE = true)
    }

    private fun isKotlinProfilerPath(path: String): Boolean =
        path.startsWith("profiler/") &&
            !path.startsWith(GO_TRIGGER_PREFIX) &&
            !path.startsWith(JVM_ENRICHER_TRIGGER_PREFIX) &&
            !path.startsWith("profiler/native/")

    private fun isProfilerKernelPath(path: String): Boolean =
        path == "profiler/native/tests/TierEAllTargetWorkload.java" ||
            path.startsWith("test-support/containers/") ||
            isKotlinProfilerPath(path)

    private fun isPortalsKernelPath(path: String): Boolean =
        path.startsWith("portals/worker/") ||
            path.startsWith("portals/runtime/") ||
            path in PORTALS_RUNTIME_EXACT

    private fun isSbobKernelPath(path: String): Boolean =
        path.startsWith("sbob/annotations/") ||
            path.startsWith("sbob/core/") ||
            path.startsWith("sbob/runtime/") ||
            path.startsWith("sbob/agent/") ||
            path.startsWith("sbob/spring-boot/")

    private fun classifyBaselineKernelPath(path: String): Collection<BaselineKernelTarget> {
        if (
            path in MUTATION_ALL_EXACT ||
            MUTATION_ALL_PREFIXES.any(path::startsWith) ||
            ENFORCER_PREFIXES.any(path::startsWith) ||
            path.startsWith("infra/dev/") ||
            path.startsWith("scripts/")
        ) {
            return listOf(BaselineKernelTarget.FULL)
        }
        if (isProfilerKernelPath(path)) {
            return listOf(BaselineKernelTarget.PROFILER)
        }
        if (isPortalsKernelPath(path)) {
            return listOf(BaselineKernelTarget.PORTALS_WORKER, BaselineKernelTarget.PORTALS_RUNTIME)
        }
        if (isSbobKernelPath(path)) {
            return listOf(BaselineKernelTarget.SBOB_AGENT, BaselineKernelTarget.SBOB_SPRING_BOOT)
        }
        if (path in SAFE_SKIP_EXACT || BASELINE_KERNEL_SAFE_SKIP_PREFIXES.any(path::startsWith)) {
            return emptyList()
        }
        return listOf(BaselineKernelTarget.FULL)
    }

    private fun isCiToolingTrigger(path: String): Boolean = path in CI_TOOLING_TRIGGER_EXACT || CI_TOOLING_TRIGGER_PREFIXES.any(path::startsWith)

    private fun isNonSourceMarkdown(path: String): Boolean = path.endsWith(".md") && "/src/" !in "/$path"

    private fun classifyMutationPath(path: String): Collection<PitModule> {
        if (path in MUTATION_ALL_EXACT || MUTATION_ALL_PREFIXES.any(path::startsWith)) {
            return PitModule.entries
        }
        if (path.startsWith("sbob/schema/")) {
            return listOf(
                PitModule.ENFORCER,
                PitModule.PROFILER,
                PitModule.PORTALS_RUNTIME,
                PitModule.PORTALS_WORKER,
                PitModule.PORTALS_CODEGEN,
                PitModule.SBOB_SCHEMA,
                PitModule.SBOB_CORE,
                PitModule.SBOB_GRAALVM_FEATURE,
                PitModule.SBOB_CLI,
                PitModule.SBOB_GRADLE_PLUGIN,
                PitModule.SBOB_RUNTIME,
                PitModule.SBOB_AGENT,
                PitModule.SBOB_SPRING_BOOT,
                PitModule.SPRING_INTEGRATION,
            )
        }
        if (ENFORCER_PREFIXES.any(path::startsWith)) {
            return listOf(
                PitModule.ENFORCER,
                PitModule.PROFILER,
                PitModule.PORTALS_RUNTIME,
                PitModule.PORTALS_WORKER,
                PitModule.PORTALS_CODEGEN,
                PitModule.SBOB_RUNTIME,
                PitModule.SBOB_AGENT,
                PitModule.SBOB_SPRING_BOOT,
                PitModule.SPRING_INTEGRATION,
            )
        }
        if (path.startsWith("sbob/annotations/") || path.startsWith("sbob/core/")) {
            return listOf(
                PitModule.SBOB_CORE,
                PitModule.SBOB_GRAALVM_FEATURE,
                PitModule.SBOB_CLI,
                PitModule.SBOB_GRADLE_PLUGIN,
                PitModule.SBOB_RUNTIME,
                PitModule.SBOB_AGENT,
                PitModule.SBOB_SPRING_BOOT,
            )
        }
        if (path.startsWith("sbob/graalvm-feature/")) {
            return listOf(PitModule.SBOB_GRAALVM_FEATURE, PitModule.SBOB_CLI, PitModule.SBOB_GRADLE_PLUGIN)
        }
        if (path.startsWith("sbob/cli/")) {
            return listOf(PitModule.SBOB_CLI)
        }
        if (path.startsWith("sbob/gradle-plugin/")) {
            return listOf(PitModule.SBOB_GRADLE_PLUGIN)
        }
        if (path.startsWith("sbob/runtime/")) {
            return listOf(PitModule.SBOB_RUNTIME, PitModule.SBOB_AGENT, PitModule.SBOB_SPRING_BOOT)
        }
        if (path.startsWith("sbob/agent/")) {
            return listOf(PitModule.SBOB_AGENT, PitModule.SBOB_SPRING_BOOT)
        }
        if (path.startsWith("sbob/spring-boot/")) {
            return listOf(PitModule.SBOB_SPRING_BOOT)
        }
        if (path.startsWith("integrations/spring/")) {
            return listOf(PitModule.SPRING_INTEGRATION)
        }
        if (
            path == "profiler/native/tests/TierEAllTargetWorkload.java" ||
            path.startsWith("test-support/containers/") ||
            isKotlinProfilerPath(path)
        ) {
            return listOf(PitModule.PROFILER)
        }
        if (path.startsWith("portals/runtime/") || path in PORTALS_RUNTIME_EXACT) {
            return listOf(PitModule.PORTALS_RUNTIME, PitModule.PORTALS_WORKER, PitModule.PORTALS_CODEGEN)
        }
        if (path.startsWith("portals/worker/")) {
            return listOf(PitModule.PORTALS_WORKER, PitModule.PORTALS_CODEGEN)
        }
        if (path.startsWith("portals/codegen/")) {
            return listOf(PitModule.PORTALS_CODEGEN)
        }
        if (path in SAFE_SKIP_EXACT || MUTATION_SAFE_SKIP_PREFIXES.any(path::startsWith)) {
            return emptyList()
        }
        return PitModule.entries
    }

    private fun triggersConfined(path: String): Boolean {
        if (path.startsWith("profiler/native/include/") || ENFORCER_PREFIXES.any(path::startsWith)) {
            return true
        }
        if (path in SAFE_SKIP_EXACT || CONFINED_SAFE_SKIP_PREFIXES.any(path::startsWith)) {
            return false
        }
        return true
    }
}
