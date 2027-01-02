package dev.mazewall.ci

import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.streams.asSequence

internal object WorkflowValidator {
    private val PINNED_ACTION_RE = Regex("""[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@]+)?@[0-9a-f]{40}""")
    private val PINNED_DOCKER_RE = Regex("""docker://[^\s@]+@sha256:[0-9a-f]{64}""")
    private val SECRETS_EXPR_RE = Regex("""\$\{\{\s*secrets\.""")
    private val GATE_LANE_ENUM_RE = Regex("""[A-Z0-9_]+\s*=\s*"([a-z0-9-]+)"""")
    private val STEP_OUTPUT_REF_RE = Regex("""steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)""")
    private val PREPARE_OUTPUT_REF_RE = Regex("""needs\.prepare-ci-tool\.outputs\.([A-Za-z0-9_-]+)""")
    private val INPUTS_EXPR_RE = Regex("""\$\{\{\s*inputs\.""")
    private val DUMMY_PLAN_DECISION =
        RoutingDecision(
            runNative = true,
            runJvmEnricher = true,
            runConfined = true,
            baselineKernelTasks = emptyList(),
            verifyBaselineResults = false,
            reason = "validator",
        )

    fun discoverFiles(repoRoot: Path): List<Path> {
        val found = sortedSetOf<Path>()
        val workflowsDir = repoRoot.resolve(".github/workflows")
        if (Files.isDirectory(workflowsDir)) {
            Files.list(workflowsDir).use { stream ->
                stream
                    .asSequence()
                    .filter { Files.isRegularFile(it) && (it.fileName.toString().endsWith(".yml") || it.fileName.toString().endsWith(".yaml")) }
                    .forEach(found::add)
            }
        }
        val actionsDir = repoRoot.resolve(".github/actions")
        if (Files.isDirectory(actionsDir)) {
            Files.walk(actionsDir).use { stream ->
                stream
                    .asSequence()
                    .filter { Files.isRegularFile(it) && (it.fileName.toString() == "action.yml" || it.fileName.toString() == "action.yaml") }
                    .forEach(found::add)
            }
        }
        return found.toList()
    }

    fun isPinnedUses(value: Any?): Boolean {
        val uses = (value as? String)?.trim() ?: return false
        if (uses.isEmpty()) return false
        if (uses.startsWith("./")) {
            return ".." !in uses.split("/")
        }
        if (uses.startsWith("docker://")) {
            return PINNED_DOCKER_RE.matches(uses)
        }
        return PINNED_ACTION_RE.matches(uses)
    }

    fun loadSingleYamlMapping(
        path: Path,
        display: String,
    ): Result<Map<String, Any?>> {
        val content = try {
            Files.readString(path, Charsets.UTF_8)
        } catch (failure: IOException) {
            return Result.failure(IllegalArgumentException("$display: ${failure.message ?: "unable to read file"}"))
        }
        val settings = LoadSettings
            .builder()
            .setAllowDuplicateKeys(false)
            .setAllowRecursiveKeys(false)
            .setMaxAliasesForCollections(50)
            .build()
        val documents = try {
            Load(settings).loadAllFromString(content).toList()
        } catch (failure: YamlEngineException) {
            return Result.failure(IllegalArgumentException("$display: ${failure.message ?: "invalid YAML"}"))
        }
        if (documents.size != 1 || documents[0] !is Map<*, *>) {
            return Result.failure(IllegalArgumentException("$display: expected one YAML mapping"))
        }
        return Result.success(toStringKeyMap(documents[0] as Map<*, *>))
    }

    fun validateWorkflowFiles(
        repoRoot: Path,
        explicitFiles: List<Path> = emptyList(),
        verifyLocalTargetsExist: Boolean = explicitFiles.isEmpty(),
    ): Pair<Int, List<String>> {
        val files = if (explicitFiles.isNotEmpty()) {
            explicitFiles.map { if (it.isAbsolute) it else repoRoot.resolve(it) }
        } else {
            discoverFiles(repoRoot)
        }
        if (files.isEmpty()) {
            return 0 to listOf("No workflow or action YAML found")
        }

        val violations = mutableListOf<String>()
        for (path in files) {
            val display = try {
                repoRoot.relativize(path).toString()
            } catch (_: IllegalArgumentException) {
                path.toString()
            }
            val doc = loadSingleYamlMapping(path, display).getOrElse { failure ->
                return files.size to listOf(failure.message ?: "$display: invalid YAML")
            }
            violations.addAll(collectUsesViolations(doc, display, repoRoot, verifyLocalTargetsExist))
            if (display.startsWith(".github/actions/")) {
                val raw = Files.readString(path, Charsets.UTF_8)
                if (SECRETS_EXPR_RE.containsMatchIn(raw)) {
                    violations.add("$display: composite actions must not reference \${{ secrets.* }} directly")
                }
            }
        }
        return files.size to violations
    }

    fun validateRepoPolicy(repoRoot: Path): List<String> {
        val violations = mutableListOf<String>()
        val ciDoc = loadSingleYamlMapping(repoRoot.resolve(".github/workflows/ci.yml"), ".github/workflows/ci.yml")
            .getOrElse { return listOf(it.message ?: "missing ci.yml") }
        val publishDoc = loadSingleYamlMapping(repoRoot.resolve(".github/workflows/_publish-preview.yml"), ".github/workflows/_publish-preview.yml")
            .getOrElse { return listOf(it.message ?: "missing _publish-preview.yml") }
        val dependabotDoc = loadSingleYamlMapping(repoRoot.resolve(".github/dependabot.yml"), ".github/dependabot.yml")
            .getOrElse { return listOf(it.message ?: "missing dependabot.yml") }
        val setupActionDoc = loadSingleYamlMapping(
            repoRoot.resolve(".github/actions/setup-jdk-gradle/action.yml"),
            ".github/actions/setup-jdk-gradle/action.yml",
        ).getOrElse { return listOf(it.message ?: "missing setup-jdk-gradle action.yml") }
        val runCiToolDoc = loadSingleYamlMapping(
            repoRoot.resolve(".github/actions/run-ci-tool/action.yml"),
            ".github/actions/run-ci-tool/action.yml",
        ).getOrElse { return listOf(it.message ?: "missing run-ci-tool action.yml") }

        val ciJobs = asStringMap(ciDoc["jobs"]) ?: return listOf(".github/workflows/ci.yml: missing jobs mapping")
        val requiredLanes = readRequiredGateLanes(repoRoot, violations)

        validateRequiredGateWiring(ciJobs, requiredLanes, violations)
        validatePrepareCiToolWiring(ciJobs, violations)
        validateJobSecurityInvariants(ciJobs, violations)
        validatePublishWiring(ciJobs, publishDoc, violations)
        validateCacheSaveAndCleanup(repoRoot, ciJobs, violations)
        validatePerfReportWorkflow(repoRoot, violations)
        validateNightlyFuzzWorkflow(repoRoot, violations)
        validateNightlyMutationWorkflow(repoRoot, violations)
        validateSecurityScannersWorkflow(repoRoot, violations)
        validateNightlyEcosystemWorkflow(repoRoot, violations)
        validateDependabotPolicy(dependabotDoc, violations)
        validateSetupJdkGradleAction(setupActionDoc, violations)
        validateRunCiToolActionOutputs(ciJobs, runCiToolDoc, violations)

        return violations
    }

    private fun readRequiredGateLanes(
        repoRoot: Path,
        violations: MutableList<String>,
    ): List<String> {
        val gateScript = repoRoot.resolve("scripts/ci_required_gate.py")
        if (!Files.isRegularFile(gateScript)) {
            violations.add("Missing scripts/ci_required_gate.py")
            return emptyList()
        }
        val text = Files.readString(gateScript, Charsets.UTF_8)
        val laneBlock = Regex("""class Lane\(Enum\):([\s\S]*?)\nclass """)
            .find(text)
            ?.groupValues
            ?.get(1)
            ?: run {
                violations.add("Unable to locate class Lane(Enum) in scripts/ci_required_gate.py")
                return emptyList()
            }
        val lanes = GATE_LANE_ENUM_RE.findAll(laneBlock).map { it.groupValues[1] }.toList()
        if (lanes.size != 6) {
            violations.add("Expected 6 lanes in scripts/ci_required_gate.py, found ${lanes.size}: $lanes")
        }
        return lanes
    }

    private fun validateRequiredGateWiring(
        ciJobs: Map<String, Any?>,
        requiredLanes: List<String>,
        violations: MutableList<String>,
    ) {
        val gate = asStringMap(ciJobs["build-test-publish"])
        if (gate == null) {
            violations.add("ci.yml: missing build-test-publish job")
            return
        }
        if (gate["name"] != "Build, Test, Security Scan & Publish") {
            violations.add("ci.yml: build-test-publish name must be 'Build, Test, Security Scan & Publish'")
        }
        val gateNeeds = asStringList(gate["needs"])
        if (gateNeeds != requiredLanes) {
            violations.add("ci.yml: build-test-publish needs $gateNeeds != required-gate lanes $requiredLanes")
        }
        for (laneId in requiredLanes) {
            if (laneId !in ciJobs) {
                violations.add("ci.yml: missing required lane job '$laneId'")
            }
        }
    }

    private fun validatePrepareCiToolWiring(
        ciJobs: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val prepare = asStringMap(ciJobs["prepare-ci-tool"])
        if (prepare == null) {
            violations.add("ci.yml: missing prepare-ci-tool job")
            return
        }
        val prepareSteps = stepsByName(prepare)
        if (asIntOrNull(asStringMap(prepareSteps["Checkout Code"]?.get("with"))?.get("fetch-depth")) != 0) {
            violations.add("ci.yml: prepare-ci-tool Checkout Code must use fetch-depth: 0")
        }
        val planStep = prepareSteps["Plan CI Lanes"]
        val planRun = planStep?.get("run") as? String ?: ""
        if (planStep?.get("id") != "plan" || "route --scope all" !in planRun) {
            violations.add("ci.yml: prepare-ci-tool must run Plan CI Lanes (id: plan) with 'route --scope all'")
        }
        val outputs = asStringMap(prepare["outputs"])
        if (outputs?.containsKey("jar_sha256") != true) {
            violations.add("ci.yml: prepare-ci-tool must export outputs.jar_sha256")
        }
        for ((key, _) in DUMMY_PLAN_DECISION.githubOutputPairs(RoutingScope.ALL)) {
            if (outputs?.containsKey(key) != true) {
                violations.add("ci.yml: prepare-ci-tool must export outputs.$key")
            }
        }
        val coreJob = asStringMap(ciJobs["core-quality"])
        if (coreJob == null) {
            violations.add("ci.yml: missing job 'core-quality'")
        } else if ("needs" in coreJob && asStringList(coreJob["needs"]).isNotEmpty()) {
            violations.add("ci.yml: 'core-quality' must start at t=0 without needs dependencies")
        }
        for (consumerJob in listOf("integrations-and-consumers", "baseline-kernel", "native-and-agentless", "confined-helper-kernel", "security-check")) {
            val job = asStringMap(ciJobs[consumerJob])
            val needs = asStringList(job?.get("needs"))
            if ("prepare-ci-tool" !in needs) {
                violations.add("ci.yml: '$consumerJob' must declare needs: [prepare-ci-tool]")
            }
        }
    }

    private fun validateJobSecurityInvariants(
        ciJobs: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val nativeSteps = stepsByName(ciJobs["native-and-agentless"])
        val expectedFetchDepth =
            "\${{ needs.prepare-ci-tool.outputs.jvm_enricher_run == 'true' && '0' || '1' }}"
        if (asStringMap(nativeSteps["Checkout Code"]?.get("with"))?.get("fetch-depth") != expectedFetchDepth) {
            violations.add(
                "ci.yml: native-and-agentless Checkout Code must preserve fetch-depth: 0 when jvm_enricher_run == 'true'",
            )
        }
        if (nativeSteps.values.any { (it["uses"] as? String)?.startsWith("actions/setup-java@") == true }) {
            violations.add("ci.yml: native-and-agentless must not run actions/setup-java (breaks CMake/JNI JDK)")
        }
        validateNativeGoCacheTrimGuard(nativeSteps, violations)

        val baselineSteps = stepsByName(ciJobs["baseline-kernel"])
        val baselineDepsHash = asStringMap(baselineSteps["Compute Container Gradle Cache Key"]?.get("env"))?.get("DEPS_HASH") as? String ?: ""
        if ("'**/gradle.lockfile'" !in baselineDepsHash) {
            violations.add("ci.yml: baseline-kernel DEPS_HASH must include '**/gradle.lockfile'")
        }
        val baselineKernelExpr = "\${{ steps.container_cache_key.outputs.kernel }}"
        val restoreBaselineOutputs = asStringMap(baselineSteps["Restore Container Gradle Task Outputs"]?.get("with"))
        val saveBaselineOutputs = asStringMap(baselineSteps["Save Container Gradle Task Outputs"]?.get("with"))
        val restoreBaselineOutputsKey = restoreBaselineOutputs?.get("key") as? String ?: ""
        val saveBaselineOutputsKey = saveBaselineOutputs?.get("key") as? String ?: ""
        if (!restoreBaselineOutputsKey.startsWith("container-gradle-build-cache-v3-") ||
            baselineKernelExpr in restoreBaselineOutputsKey ||
            restoreBaselineOutputsKey != saveBaselineOutputsKey
        ) {
            violations.add(
                "ci.yml: baseline-kernel Restore/Save Container Gradle Task Outputs keys must match container-gradle-build-cache-v3-* without host kernel partitioning",
            )
        }

        val confinedSteps = stepsByName(ciJobs["confined-helper-kernel"])
        val confinedDepInputs = asStringMap(confinedSteps["Identify Confined Gradle Inputs"]?.get("env"))?.get("DEPENDENCY_INPUTS") as? String ?: ""
        if ("'sbob/schema/gradle.lockfile'" in confinedDepInputs) {
            violations.add("ci.yml: confined-helper-kernel DEPENDENCY_INPUTS must not include 'sbob/schema/gradle.lockfile'")
        }
        val restoreConfinedDeps = asStringMap(confinedSteps["Restore Confined Gradle Dependencies"]?.get("with"))
        val saveConfinedDeps = asStringMap(confinedSteps["Save Confined Gradle Dependencies"]?.get("with"))
        val restoreConfinedDepsKey = restoreConfinedDeps?.get("key") as? String ?: ""
        val saveConfinedDepsKey = saveConfinedDeps?.get("key") as? String ?: ""
        if (!restoreConfinedDepsKey.startsWith("confined-dependencies-v5-") || restoreConfinedDepsKey != saveConfinedDepsKey) {
            violations.add("ci.yml: confined-helper-kernel Restore/Save Confined Gradle Dependencies keys must match confined-dependencies-v5-*")
        }
        val buildInputs = asStringMap(confinedSteps["Identify Confined Gradle Inputs"]?.get("env"))?.get("BUILD_INPUTS") as? String ?: ""
        if ("!tools/ci/**" !in buildInputs || "!**/build/**" !in buildInputs || "!**/.gradle/**" !in buildInputs) {
            violations.add("ci.yml: confined-helper-kernel BUILD_INPUTS must exclude '!tools/ci/**', '!**/build/**', and '!**/.gradle/**'")
        }
        val imageExpr = "\${{ steps.confined_image.outputs.id }}"
        val kernelExpr = "\${{ steps.confined_gradle_key.outputs.kernel }}"
        val restoreConfinedOutputs = asStringMap(confinedSteps["Restore Confined Gradle Task Outputs"]?.get("with"))
        val saveConfinedOutputs = asStringMap(confinedSteps["Save Confined Gradle Task Outputs"]?.get("with"))
        val restoreConfinedOutputsKey = restoreConfinedOutputs?.get("key") as? String ?: ""
        val saveConfinedOutputsKey = saveConfinedOutputs?.get("key") as? String ?: ""
        if (!restoreConfinedOutputsKey.startsWith("confined-task-outputs-v4-") ||
            imageExpr !in restoreConfinedOutputsKey ||
            kernelExpr in restoreConfinedOutputsKey ||
            restoreConfinedOutputsKey != saveConfinedOutputsKey
        ) {
            violations.add(
                "ci.yml: confined-helper-kernel Restore/Save Confined Gradle Task Outputs keys must match confined-task-outputs-v4-* with image ID and without host kernel partitioning",
            )
        }
        val confinedOutputsRestoreLines =
            (restoreConfinedOutputs?.get("restore-keys") as? String ?: "")
                .lines()
                .map(String::trim)
                .filter(String::isNotEmpty)
        val expectedConfinedFallback =
            "confined-task-outputs-v4-\${{ runner.os }}-\${{ runner.arch }}-$imageExpr-"
        if (expectedConfinedFallback !in confinedOutputsRestoreLines ||
            confinedOutputsRestoreLines.any { imageExpr !in it || kernelExpr in it }
        ) {
            violations.add(
                "ci.yml: confined-helper-kernel Restore Confined Gradle Task Outputs must keep image-scoped fallback '$expectedConfinedFallback' without cross-image fallback or host kernel partitioning",
            )
        }
        if ("Restore Confined Configuration Cache" in confinedSteps || "Save Confined Configuration Cache" in confinedSteps) {
            violations.add(
                "ci.yml: confined-helper-kernel must not contain Restore/Save Confined Configuration Cache steps",
            )
        }
        val confinedTestEnv = asStringMap(confinedSteps["Run Fresh Confined Helper Kernel Tests"]?.get("env"))
        if (confinedTestEnv?.get("MAZEWALL_CONFINED_ALLOW_CACHE") !=
            "\${{ github.event_name == 'pull_request' && '1' || (github.event_name == 'push' && github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch && 'seed' || '0') }}"
        ) {
            violations.add(
                "ci.yml: confined-helper-kernel Run Fresh Confined Helper Kernel Tests must set MAZEWALL_CONFINED_ALLOW_CACHE to 1 on PR, seed on default-branch push, 0 otherwise",
            )
        }

        val securitySteps = stepsByName(ciJobs["security-check"])
        if (asIntOrNull(asStringMap(securitySteps["Checkout Code"]?.get("with"))?.get("fetch-depth")) != 0) {
            violations.add("ci.yml: security-check Checkout Code must use fetch-depth: 0")
        }
        for (step in securitySteps.values) {
            val uses = step["uses"] as? String ?: continue
            if (uses.startsWith("gradle/actions/setup-gradle@") ||
                uses.startsWith("actions/setup-java@") ||
                uses.startsWith("./.github/actions/setup-jdk-gradle")
            ) {
                violations.add("ci.yml: security-check must not invoke setup-java or setup-gradle (found $uses)")
            }
        }
        validateSecurityCheckActionlint(securitySteps, violations)
        val zizmorUses = securitySteps["Audit Workflows with zizmor"]?.get("uses") as? String ?: ""
        if (!zizmorUses.startsWith("zizmorcore/zizmor-action@")) {
            violations.add("ci.yml: security-check must run pinned zizmorcore/zizmor-action")
        }
        val shellcheckRun = securitySteps["Lint Shell Scripts with shellcheck"]?.get("run") as? String ?: ""
        if ("shellcheck" !in shellcheckRun) {
            violations.add("ci.yml: security-check must run shellcheck")
        }
    }

    internal fun validateNativeGoCacheTrimGuard(
        nativeSteps: Map<String, Map<String, Any?>>,
        violations: MutableList<String>,
    ) {
        val goGateSteps =
            listOf(
                "Run JVM Enricher Go and eBPF Unit, Vulnerability, and Build Gates",
            )
        for (stepName in goGateSteps) {
            val runScript = nativeSteps[stepName]?.get("run") as? String ?: ""
            if ("\"\$GOCACHE/trim.txt\"" !in runScript) {
                violations.add(
                    "ci.yml: native-and-agentless '$stepName' must refresh \"\$GOCACHE/trim.txt\" to prevent Go's 5-day DiskCache.Trim() wipe",
                )
            }
        }
    }

    internal fun validateSecurityCheckActionlint(
        securitySteps: Map<String, Map<String, Any?>>,
        violations: MutableList<String>,
    ) {
        val actionlintRun = securitySteps["Lint Workflows with actionlint"]?.get("run") as? String ?: ""
        if ("actionlint" !in actionlintRun) {
            violations.add("ci.yml: security-check must run actionlint")
        }
        if ("curl " in actionlintRun && "--retry" !in actionlintRun) {
            violations.add("ci.yml: security-check actionlint download must configure curl --retry")
        }
        val actionlintRestoreKey =
            asStringMap(securitySteps["Restore Cached actionlint Binary"]?.get("with"))?.get("key") as? String ?: ""
        if (!actionlintRestoreKey.startsWith("actionlint-v1-")) {
            violations.add("ci.yml: security-check must restore cached actionlint binary under actionlint-v1-*")
        }
    }

    private fun validatePublishWiring(
        ciJobs: Map<String, Any?>,
        publishDoc: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        if ("publish" in ciJobs) {
            violations.add("ci.yml: snapshot publishing is disabled and must not run in ci.yml")
        }

        val previewCaller = asStringMap(ciJobs["publish-preview"])
        if (previewCaller == null) {
            violations.add("ci.yml: missing publish-preview reusable workflow caller")
            return
        }
        if (previewCaller["uses"] != "./.github/workflows/_publish-preview.yml") {
            violations.add("ci.yml: publish-preview must call ./.github/workflows/_publish-preview.yml")
        }
        if (asStringList(previewCaller["needs"]) != listOf("build-test-publish")) {
            violations.add("ci.yml: publish-preview caller must depend on [build-test-publish]")
        }
        val callerPerms = asStringMap(previewCaller["permissions"])
        if (callerPerms?.get("packages") != "write") {
            violations.add("ci.yml: publish-preview caller must declare packages: write")
        }
        val callerSecrets = asStringMap(previewCaller["secrets"])
        if (callerSecrets?.containsKey("GRADLE_ENCRYPTION_KEY") == true) {
            violations.add("ci.yml: publish-preview caller must not pass GRADLE_ENCRYPTION_KEY (preview publishes cache-free)")
        }

        val topPerms = asStringMap(publishDoc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("_publish-preview.yml: must declare empty top-level permissions: {}")
        }
        val onBlock = asStringMap(publishDoc["on"])
        val workflowCall = asStringMap(onBlock?.get("workflow_call"))
        val callSecrets = asStringMap(workflowCall?.get("secrets"))
        if (callSecrets?.containsKey("GRADLE_ENCRYPTION_KEY") == true) {
            violations.add("_publish-preview.yml: workflow_call.secrets must not declare GRADLE_ENCRYPTION_KEY (preview publishes cache-free)")
        }
        val subJobs = asStringMap(publishDoc["jobs"]) ?: emptyMap()
        val pubPreview = asStringMap(subJobs["publish-preview"])
        val pubSteps = stepsByName(pubPreview)
        if (pubSteps.values.any { (it["uses"] as? String)?.startsWith("./.github/actions/setup-jdk-gradle") == true }) {
            violations.add("_publish-preview.yml: publish-preview must not use setup-jdk-gradle (use plain actions/setup-java for hermeticity)")
        }
        val checkout = pubSteps.values.firstOrNull { (it["uses"] as? String)?.startsWith("actions/checkout@") == true }
        if (asIntOrNull(asStringMap(checkout?.get("with"))?.get("fetch-depth")) != 0) {
            violations.add("_publish-preview.yml: publish-preview checkout must keep fetch-depth: 0")
        }
        val stagePreviewRun = pubSteps["Stage Preview Publications"]?.get("run") as? String ?: ""
        if ("--no-build-cache" !in stagePreviewRun) {
            violations.add("_publish-preview.yml: 'Stage Preview Publications' must pass --no-build-cache")
        }
        val verifyPkg = asStringMap(subJobs["verify-preview-packages"])
        if (asStringMap(verifyPkg?.get("permissions"))?.get("packages") != "read") {
            violations.add("_publish-preview.yml: verify-preview-packages must restrict permissions to packages: read")
        }
        val verifySteps = stepsByName(verifyPkg)
        if (verifySteps.values.any { (it["uses"] as? String)?.startsWith("./.github/actions/setup-jdk-gradle") == true }) {
            violations.add("_publish-preview.yml: verify-preview-packages must not use setup-jdk-gradle")
        }
    }

    private fun validateDependabotPolicy(
        dependabotDoc: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        if (asIntOrNull(dependabotDoc["version"]) != 2) {
            violations.add(".github/dependabot.yml: version must be 2")
        }
        val updates = asListOfMaps(dependabotDoc["updates"])
        if (updates.any { it["directory"] == "/build-logic" || it["directory"] == "/tools/ci" }) {
            violations.add(".github/dependabot.yml: must not declare separate /build-logic or /tools/ci entries")
        }
        if (updates.any { asIntOrNull(it["open-pull-requests-limit"]) != 1 }) {
            violations.add(".github/dependabot.yml: every ecosystem must set open-pull-requests-limit: 1")
        }
        if (updates.any { it["package-ecosystem"] == "gradle" }) {
            violations.add(".github/dependabot.yml: must not declare package-ecosystem: gradle entries")
        }
    }

    internal fun validateSetupJdkGradleAction(
        setupActionDoc: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val runs = asStringMap(setupActionDoc["runs"])
        val setupStep = asListOfMaps(runs?.get("steps")).firstOrNull { it["name"] == "Setup Gradle" }
        val setupWith = asStringMap(setupStep?.get("with"))
        val readOnlyExpr = setupWith?.get("cache-read-only") as? String ?: ""
        if ("github.event.repository.default_branch" !in readOnlyExpr ||
            "inputs.cache-read-only == 'true'" !in readOnlyExpr ||
            "pull_request" in readOnlyExpr ||
            "dependabot[bot]" in readOnlyExpr
        ) {
            violations.add(
                ".github/actions/setup-jdk-gradle/action.yml: Setup Gradle cache-read-only must allow writes only on default-branch pushes",
            )
        }
        val strictMatchExpr = setupWith?.get("gradle-home-cache-strict-match") as? String ?: ""
        if ("inputs.cache-read-only != 'true'" !in strictMatchExpr ||
            "github.event.repository.default_branch" !in strictMatchExpr ||
            "pull_request" in strictMatchExpr ||
            "dependabot[bot]" in strictMatchExpr
        ) {
            violations.add(
                ".github/actions/setup-jdk-gradle/action.yml: Setup Gradle gradle-home-cache-strict-match must allow writes only on default-branch pushes when cache-read-only != 'true'",
            )
        }
        val setupEnv = asStringMap(setupStep?.get("env"))
        val cacheKeyJobExpr = setupEnv?.get("GRADLE_BUILD_ACTION_CACHE_KEY_JOB") as? String ?: ""
        if ("inputs.cache-read-only == 'true'" !in cacheKeyJobExpr || "'core-quality'" !in cacheKeyJobExpr) {
            violations.add(
                ".github/actions/setup-jdk-gradle/action.yml: Setup Gradle env.GRADLE_BUILD_ACTION_CACHE_KEY_JOB must fall back to 'core-quality' only when inputs.cache-read-only == 'true'",
            )
        }
        val excludes = (setupWith?.get("gradle-home-cache-excludes") as? String)
            ?.lineSequence()
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            ?.toSet()
            ?: emptySet()
        if ("caches/mazewall-test-kit" !in excludes) {
            violations.add(
                ".github/actions/setup-jdk-gradle/action.yml: Setup Gradle gradle-home-cache-excludes must exclude caches/mazewall-test-kit",
            )
        }
    }

    internal fun validateRunCiToolActionOutputs(
        ciJobs: Map<String, Any?>,
        runCiToolDoc: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val declaredOutputs = asStringMap(runCiToolDoc["outputs"]) ?: emptyMap()
        validateActionOutputForwarding(declaredOutputs, DUMMY_PLAN_DECISION, violations)
        validatePrepareOutputReferences(ciJobs, violations)
        val execKeyToOutputName = buildExecKeyToOutputMap(declaredOutputs)
        validateJobRouteStepOutputs(ciJobs, declaredOutputs, DUMMY_PLAN_DECISION, execKeyToOutputName, violations)
    }

    private fun validateActionOutputForwarding(
        declaredOutputs: Map<String, Any?>,
        dummyDecision: RoutingDecision,
        violations: MutableList<String>,
    ) {
        val singleScopes = RoutingScope.entries.filter { it != RoutingScope.ALL }
        val emittedKeys =
            singleScopes
                .flatMap { scope -> dummyDecision.githubOutputPairs(scope).map { it.first } }
                .distinct()
        for (key in emittedKeys) {
            val expectedExpr = "\${{ steps.exec.outputs.$key }}"
            val exposed = declaredOutputs.values.any { asStringMap(it)?.get("value") == expectedExpr }
            if (!exposed) {
                violations.add(
                    ".github/actions/run-ci-tool/action.yml: missing output forwarding '$expectedExpr'",
                )
            }
        }
    }

    private fun validatePrepareOutputReferences(
        ciJobs: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val prepareOutputs = asStringMap(asStringMap(ciJobs["prepare-ci-tool"])?.get("outputs")) ?: emptyMap()

        fun scanPrepareRefs(
            value: Any?,
            jobId: String,
        ) {
            when (value) {
                is String -> PREPARE_OUTPUT_REF_RE.findAll(value).forEach { m ->
                    val outputKey = m.groupValues[1]
                    if (outputKey !in prepareOutputs) {
                        violations.add(
                            "ci.yml: job '$jobId' references needs.prepare-ci-tool.outputs.$outputKey which is undeclared in prepare-ci-tool.outputs",
                        )
                    }
                }
                is Map<*, *> -> value.values.forEach { scanPrepareRefs(it, jobId) }
                is List<*> -> value.forEach { scanPrepareRefs(it, jobId) }
            }
        }
        for ((jobId, rawJob) in ciJobs) {
            scanPrepareRefs(rawJob, jobId)
        }
    }

    private fun buildExecKeyToOutputMap(declaredOutputs: Map<String, Any?>): Map<String, String> {
        val execKeyToOutputName = linkedMapOf<String, String>()
        val execOutputRe = Regex("""^\$\{\{\s*steps\.exec\.outputs\.([A-Za-z0-9_-]+)\s*}}$""")
        for ((actionKey, rawOut) in declaredOutputs) {
            val expr = asStringMap(rawOut)?.get("value") as? String ?: continue
            val match = execOutputRe.matchEntire(expr.trim())
            if (match != null) {
                execKeyToOutputName[match.groupValues[1]] = actionKey
            }
        }
        return execKeyToOutputName
    }

    private fun validateJobRouteStepOutputs(
        ciJobs: Map<String, Any?>,
        declaredOutputs: Map<String, Any?>,
        dummyDecision: RoutingDecision,
        execKeyToOutputName: Map<String, String>,
        violations: MutableList<String>,
    ) {
        for ((jobId, rawJob) in ciJobs) {
            val steps = asListOfMaps(asStringMap(rawJob)?.get("steps"))
            val ciToolRouteSteps =
                steps
                    .filter { (it["uses"] as? String)?.trim() == "./.github/actions/run-ci-tool" }
                    .mapNotNull { step ->
                        val id = step["id"] as? String ?: return@mapNotNull null
                        id to step
                    }.toMap()
            if (ciToolRouteSteps.isEmpty()) continue
            val referenced = collectStepOutputRefs(steps)
            for ((stepId, outputKey) in referenced) {
                if (stepId !in ciToolRouteSteps) continue
                if (outputKey !in declaredOutputs) {
                    violations.add(
                        "ci.yml: job '$jobId' references steps.$stepId.outputs.$outputKey which is undeclared in .github/actions/run-ci-tool/action.yml",
                    )
                    continue
                }
                val stepWith = asStringMap(ciToolRouteSteps[stepId]?.get("with"))
                if (stepWith?.get("command") == "route") {
                    validateRouteStepScopeOutput(jobId, stepId, outputKey, stepWith, dummyDecision, execKeyToOutputName, violations)
                }
            }
        }
    }

    private fun validateRouteStepScopeOutput(
        jobId: String,
        stepId: String,
        outputKey: String,
        stepWith: Map<String, Any?>,
        dummyDecision: RoutingDecision,
        execKeyToOutputName: Map<String, String>,
        violations: MutableList<String>,
    ) {
        val scopeRaw = (stepWith["scope"] as? String).orEmpty()
        val scope = RoutingScope.fromCliValue(scopeRaw)
        if (scope == null) {
            violations.add("ci.yml: job '$jobId' step '$stepId' has invalid run-ci-tool scope '$scopeRaw'")
            return
        }
        val allowedOutputs =
            dummyDecision
                .githubOutputPairs(scope)
                .map { (rawKey, _) -> execKeyToOutputName[rawKey] ?: rawKey }
                .toSet()
        if (outputKey !in allowedOutputs) {
            violations.add(
                "ci.yml: job '$jobId' references steps.$stepId.outputs.$outputKey which is not emitted by scope '${scope.cliValue}'",
            )
        }
    }

    private fun collectStepOutputRefs(steps: List<Map<String, Any?>>): Set<Pair<String, String>> {
        val refs = linkedSetOf<Pair<String, String>>()

        fun scanValue(value: Any?) {
            when (value) {
                is String -> STEP_OUTPUT_REF_RE.findAll(value).forEach { m -> refs += m.groupValues[1] to m.groupValues[2] }
                is Map<*, *> -> value.values.forEach(::scanValue)
                is List<*> -> value.forEach(::scanValue)
            }
        }
        for (step in steps) {
            scanValue(step["if"])
            scanValue(step["run"])
            scanValue(step["env"])
            scanValue(step["with"])
        }
        return refs
    }

    internal fun validateCacheRestoreSavePairs(
        ciJobs: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        fun normalizedPaths(step: Map<String, Any?>): List<String> =
            ((asStringMap(step["with"])?.get("path") as? String) ?: "")
                .lines()
                .map(String::trim)
                .filter(String::isNotEmpty)

        fun keyPrefix(key: String): String {
            val exprIdx = key.indexOf("\${{")
            val raw = if (exprIdx >= 0) key.substring(0, exprIdx) else key
            return raw.ifEmpty { key }
        }

        for ((jobId, rawJob) in ciJobs) {
            val stepsList = asListOfMaps(asStringMap(rawJob)?.get("steps"))
            val stepsById = stepsList.mapNotNull { s -> (s["id"] as? String)?.let { it to s } }.toMap()
            val restores = stepsList.filter { (it["uses"] as? String)?.startsWith("actions/cache/restore@") == true }
            val saves = stepsList.filter { (it["uses"] as? String)?.startsWith("actions/cache/save@") == true }
            if (restores.isEmpty() && saves.isEmpty()) continue

            val restoreByPrefix = restores.groupBy { keyPrefix((asStringMap(it["with"])?.get("key") as? String).orEmpty()) }
            val saveByPrefix = saves.groupBy { keyPrefix((asStringMap(it["with"])?.get("key") as? String).orEmpty()) }

            if (restoreByPrefix.keys != saveByPrefix.keys) {
                violations.add("ci.yml: job '$jobId' cache restore/save prefix mismatch (restores=${restoreByPrefix.keys.sorted()}, saves=${saveByPrefix.keys.sorted()})")
                continue
            }
            for ((prefix, restoreGroup) in restoreByPrefix) {
                val saveGroup = saveByPrefix.getValue(prefix)
                if (restoreGroup.size != 1 || saveGroup.size != 1) {
                    violations.add("ci.yml: job '$jobId' cache prefix '$prefix' must have a 1-to-1 restore/save pair")
                    continue
                }
                val restoreStep = restoreGroup.single()
                val saveStep = saveGroup.single()
                val restoreKey = (asStringMap(restoreStep["with"])?.get("key") as? String).orEmpty().trim()
                val saveKey = (asStringMap(saveStep["with"])?.get("key") as? String).orEmpty().trim()
                if (restoreKey != saveKey) {
                    violations.add("ci.yml: job '$jobId' cache '$prefix' restore key '$restoreKey' != save key '$saveKey'")
                }
                val restorePaths = normalizedPaths(restoreStep)
                val savePaths = normalizedPaths(saveStep)
                if (restorePaths != savePaths) {
                    violations.add("ci.yml: job '$jobId' cache '$prefix' restore path $restorePaths != save path $savePaths")
                }
                val restoreId = restoreStep["id"] as? String
                if (restoreId.isNullOrBlank()) {
                    violations.add("ci.yml: job '$jobId' cache restore '$prefix' must declare an id")
                    continue
                }
                val directGuard = "steps.$restoreId.outputs.cache-hit != 'true'"
                val saveIf = (saveStep["if"] as? String).orEmpty()
                val directHitGuarded = directGuard in saveIf
                val indirectHitGuarded =
                    !directHitGuarded &&
                        Regex("""steps\.([A-Za-z0-9_-]+)\.outcome\s*==\s*'success'""")
                            .findAll(saveIf)
                            .any { match ->
                                val producerIf = (stepsById[match.groupValues[1]]?.get("if") as? String).orEmpty()
                                directGuard in producerIf
                            }
                if (!directHitGuarded && !indirectHitGuarded) {
                    violations.add("ci.yml: job '$jobId' cache save '$prefix' must guard on $directGuard")
                }
            }
        }
    }

    internal fun validateCacheSaveAndCleanup(
        repoRoot: Path,
        ciJobs: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        validateCacheRestoreSavePairs(ciJobs, violations)
        val writerJobs = linkedSetOf<String>()
        for ((jobId, rawJob) in ciJobs) {
            for (step in stepsByName(rawJob).values) {
                val uses = step["uses"] as? String ?: continue
                if (uses == "./.github/actions/setup-jdk-gradle") {
                    val readOnly = asStringMap(step["with"])?.get("cache-read-only")
                    if (readOnly == "false" || readOnly == false) {
                        violations.add("ci.yml: $jobId must not pass cache-read-only: false to setup-jdk-gradle")
                    } else if (readOnly != "true" && readOnly != true) {
                        writerJobs.add(jobId)
                    }
                }
                if (!uses.startsWith("actions/cache/save@")) continue
                val stepName = step["name"] as? String ?: "<unnamed>"
                val cond = step["if"] as? String ?: ""
                if ("github.event_name == 'push'" !in cond ||
                    "github.ref_type == 'branch'" !in cond ||
                    "github.event.repository.default_branch" !in cond ||
                    "pull_request" in cond
                ) {
                    violations.add("ci.yml: $jobId '$stepName' must remain default-branch push only")
                }
                val keyRaw = (asStringMap(step["with"])?.get("key") as? String)?.trim().orEmpty()
                val keyPrefix = keyRaw.substringBefore("\${{")
                if (!MasterCachePruner.isKnownMasterCachePrefix(keyPrefix)) {
                    violations.add("ci.yml: $jobId '$stepName' cache key prefix '$keyPrefix' is unclassified in MasterCachePruner")
                }
            }
        }
        if (writerJobs != MasterCachePruner.WRITER_GRADLE_HOME_JOBS) {
            violations.add(
                "ci.yml: setup-jdk-gradle writer jobs $writerJobs != MasterCachePruner.WRITER_GRADLE_HOME_JOBS ${MasterCachePruner.WRITER_GRADLE_HOME_JOBS}",
            )
        }

        val cleanupPath = repoRoot.resolve(".github/workflows/cache-cleanup.yml")
        val cleanupDoc = loadSingleYamlMapping(cleanupPath, ".github/workflows/cache-cleanup.yml")
            .getOrElse {
                violations.add(it.message ?: "missing cache-cleanup.yml")
                return
            }
        val cleanupOn = asStringMap(cleanupDoc["on"])
        val prTypes = asStringList(asStringMap(cleanupOn?.get("pull_request"))?.get("types"))
        if ("closed" !in prTypes) {
            violations.add("cache-cleanup.yml: must trigger on pull_request types: [closed]")
        }
        if (asListOfMaps(cleanupOn?.get("schedule")).isEmpty()) {
            violations.add("cache-cleanup.yml: must declare schedule for prune-default-branch")
        }
        val topPerms = asStringMap(cleanupDoc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("cache-cleanup.yml: must declare empty top-level permissions: {}")
        }
        val cleanupJobs = asStringMap(cleanupDoc["jobs"])
        val cleanupJob = asStringMap(cleanupJobs?.get("cleanup"))
        val cleanupIf = cleanupJob?.get("if") as? String ?: ""
        if ("github.event_name == 'pull_request'" !in cleanupIf) {
            violations.add("cache-cleanup.yml: cleanup job if must guard on github.event_name == 'pull_request'")
        }
        val perms = asStringMap(cleanupJob?.get("permissions")) ?: emptyMap()
        if (perms["actions"] != "write" || "contents" in perms || "packages" in perms) {
            violations.add("cache-cleanup.yml: cleanup job permissions must scope strictly to actions: write")
        }

        val pruneJob = asStringMap(cleanupJobs?.get("prune-default-branch"))
        if (pruneJob == null) {
            violations.add("cache-cleanup.yml: missing prune-default-branch job")
            return
        }
        val pruneIf = pruneJob["if"] as? String ?: ""
        val hasAllowedTrigger =
            "github.event_name == 'schedule'" in pruneIf ||
                "github.event_name == 'workflow_dispatch'" in pruneIf ||
                "github.event_name == 'workflow_run'" in pruneIf
        if (!hasAllowedTrigger || "pull_request" in pruneIf) {
            violations.add("cache-cleanup.yml: prune-default-branch must trigger only on schedule, workflow_dispatch, or workflow_run")
        }
        val pruneConcurrency = asStringMap(pruneJob["concurrency"])
        if (pruneConcurrency?.get("cancel-in-progress") != false) {
            violations.add("cache-cleanup.yml: prune-default-branch must set concurrency.cancel-in-progress: false")
        }
        val prunePerms = asStringMap(pruneJob["permissions"]) ?: emptyMap()
        if (prunePerms["actions"] != "write" || prunePerms["contents"] != "read" || "packages" in prunePerms) {
            violations.add("cache-cleanup.yml: prune-default-branch permissions must be actions: write and contents: read")
        }
        for (step in asListOfMaps(pruneJob["steps"])) {
            val run = step["run"] as? String ?: continue
            if (INPUTS_EXPR_RE.containsMatchIn(run)) {
                violations.add("cache-cleanup.yml: prune-default-branch must not interpolate inputs.* directly in run:")
            }
        }
    }

    internal fun validatePerfReportWorkflow(
        repoRoot: Path,
        violations: MutableList<String>,
    ) {
        val perfPath = repoRoot.resolve(".github/workflows/ci-perf-report.yml")
        val perfDoc = loadSingleYamlMapping(perfPath, ".github/workflows/ci-perf-report.yml")
            .getOrElse {
                violations.add(it.message ?: "missing ci-perf-report.yml")
                return
            }
        val onBlock = asStringMap(perfDoc["on"])
        if (asListOfMaps(onBlock?.get("schedule")).isEmpty()) {
            violations.add("ci-perf-report.yml: must declare schedule trigger")
        }
        val topPerms = asStringMap(perfDoc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("ci-perf-report.yml: must declare empty top-level permissions: {}")
        }
        val perfJob = asStringMap(asStringMap(perfDoc["jobs"])?.get("perf-report"))
        if (perfJob == null) {
            violations.add("ci-perf-report.yml: missing perf-report job")
            return
        }
        val perms = asStringMap(perfJob["permissions"]) ?: emptyMap()
        if (perms["actions"] != "read" || perms["contents"] != "read" || perms.size != 2) {
            violations.add("ci-perf-report.yml: perf-report permissions must be strictly actions: read and contents: read")
        }
        for (step in asListOfMaps(perfJob["steps"])) {
            val run = step["run"] as? String ?: continue
            if (INPUTS_EXPR_RE.containsMatchIn(run)) {
                violations.add("ci-perf-report.yml: must not interpolate inputs.* directly in run:")
            }
        }
    }

    internal fun validateNightlyMutationWorkflow(
        repoRoot: Path,
        violations: MutableList<String>,
    ) {
        val workflowPath = repoRoot.resolve(".github/workflows/nightly-mutation.yml")
        val doc = loadSingleYamlMapping(workflowPath, ".github/workflows/nightly-mutation.yml")
            .getOrElse {
                violations.add(it.message ?: "missing nightly-mutation.yml")
                return
            }
        val topPerms = asStringMap(doc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("nightly-mutation.yml: must declare empty top-level permissions: {}")
        }
        val onBlock = asStringMap(doc["on"])
        if (asListOfMaps(onBlock?.get("schedule")).isEmpty()) {
            violations.add("nightly-mutation.yml: must declare schedule trigger")
        }
        if (onBlock?.containsKey("pull_request") == true) {
            violations.add("nightly-mutation.yml: must not trigger on pull_request")
        }
        val jobs = asStringMap(doc["jobs"]) ?: emptyMap()
        val mutJob = asStringMap(jobs["mutation-tests"])
        if (mutJob == null) {
            violations.add("nightly-mutation.yml: missing mutation-tests job")
        } else {
            val steps = stepsByName(mutJob)
            val setupWith = asStringMap(steps["Setup JDK 25 & Gradle"]?.get("with"))
            val setupUses = steps["Setup JDK 25 & Gradle"]?.get("uses") as? String ?: ""
            if (setupUses != "./.github/actions/setup-jdk-gradle" ||
                (setupWith?.get("cache-read-only") != "true" && setupWith?.get("cache-read-only") != true)
            ) {
                violations.add("nightly-mutation.yml: mutation-tests must use ./.github/actions/setup-jdk-gradle with cache-read-only: true")
            }
            val selectRun = steps["Select Mutation Shard"]?.get("run") as? String ?: ""
            val requiredTasks = listOf(
                ":platform:pitest",
                ":enforcer:pitest",
                ":profiler:pitest",
                ":kernelhound:pitest",
                ":portals:runtime:pitest",
                ":portals:worker:pitest",
                ":sbob:schema:pitest",
                ":sbob:core:pitest",
                ":sbob:runtime:pitest",
                ":sbob:agent:pitest",
            )
            for (task in requiredTasks) {
                if (task !in selectRun) {
                    violations.add("nightly-mutation.yml: Select Mutation Shard missing PIT task $task")
                }
            }
            for (step in asListOfMaps(mutJob["steps"])) {
                val run = step["run"] as? String ?: continue
                if (INPUTS_EXPR_RE.containsMatchIn(run)) {
                    violations.add("nightly-mutation.yml: must not interpolate inputs.* directly in run:")
                }
            }
        }
        val reportJob = asStringMap(jobs["report-status"])
        if (reportJob == null) {
            violations.add("nightly-mutation.yml: missing report-status job")
        } else {
            if (asStringList(reportJob["needs"]) != listOf("mutation-tests")) {
                violations.add("nightly-mutation.yml: report-status must declare needs: [mutation-tests]")
            }
            val reportPerms = asStringMap(reportJob["permissions"]) ?: emptyMap()
            if (reportPerms["issues"] != "write" || "contents" in reportPerms) {
                violations.add("nightly-mutation.yml: report-status permissions must include issues: write without contents permissions")
            }
        }
    }

    internal fun validateSecurityScannersWorkflow(
        repoRoot: Path,
        violations: MutableList<String>,
    ) {
        val workflowPath = repoRoot.resolve(".github/workflows/security-scanners.yml")
        val doc = loadSingleYamlMapping(workflowPath, ".github/workflows/security-scanners.yml")
            .getOrElse {
                violations.add(it.message ?: "missing security-scanners.yml")
                return
            }
        val topPerms = asStringMap(doc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("security-scanners.yml: must declare empty top-level permissions: {}")
        }
        val onBlock = asStringMap(doc["on"])
        if (asListOfMaps(onBlock?.get("schedule")).isEmpty()) {
            violations.add("security-scanners.yml: must declare schedule trigger")
        }
        if (onBlock?.containsKey("pull_request") == true) {
            violations.add("security-scanners.yml: must not trigger on pull_request")
        }
        val codeqlJob = asStringMap(asStringMap(doc["jobs"])?.get("codeql"))
        if (codeqlJob == null) {
            violations.add("security-scanners.yml: missing codeql job")
        } else {
            val perms = asStringMap(codeqlJob["permissions"]) ?: emptyMap()
            if (perms["security-events"] != "write") {
                violations.add("security-scanners.yml: codeql permissions must include security-events: write")
            }
            val steps = stepsByName(codeqlJob)
            val setupWith = asStringMap(steps["Setup JDK 25 & Gradle"]?.get("with"))
            if (setupWith?.get("cache-read-only") != "true" && setupWith?.get("cache-read-only") != true) {
                violations.add("security-scanners.yml: Setup JDK 25 & Gradle must set cache-read-only: true")
            }
            val buildRun = steps["Build JVM Modules for CodeQL"]?.get("run") as? String ?: ""
            validateCodeqlJvmModuleParity(repoRoot, buildRun, violations)
        }
    }

    private fun validateCodeqlJvmModuleParity(
        repoRoot: Path,
        buildRun: String,
        violations: MutableList<String>,
    ) {
        val settingsFile = repoRoot.resolve("settings.gradle.kts")
        if (!Files.isRegularFile(settingsFile)) return
        val includeRe = Regex("""^include\("(:[^"]+)"\)""")
        val taskTokens = Regex("""\S+""").findAll(buildRun).map { it.value }.toSet()
        for (line in Files.readAllLines(settingsFile)) {
            val module = includeRe.matchEntire(line)?.groupValues?.get(1) ?: continue
            if (module.startsWith(":demos:") || module.startsWith(":test-support:")) continue
            val moduleDir = repoRoot.resolve(module.removePrefix(":").replace(':', '/'))
            val hasKotlin = Files.isDirectory(moduleDir.resolve("src/main/kotlin"))
            val hasJava = Files.isDirectory(moduleDir.resolve("src/main/java"))
            if (!hasKotlin && !hasJava) continue
            val coveredByClasses = "$module:classes" in taskTokens
            val coveredByCompile =
                (!hasKotlin || "$module:compileKotlin" in taskTokens) &&
                    (!hasJava || "$module:compileJava" in taskTokens)
            if (!coveredByClasses && !coveredByCompile) {
                violations.add("security-scanners.yml: Build JVM Modules for CodeQL missing $module:classes")
            }
        }
    }

    internal fun validateNightlyEcosystemWorkflow(
        repoRoot: Path,
        violations: MutableList<String>,
    ) {
        val workflowPath = repoRoot.resolve(".github/workflows/nightly-ecosystem.yml")
        val doc = loadSingleYamlMapping(workflowPath, ".github/workflows/nightly-ecosystem.yml")
            .getOrElse {
                violations.add(it.message ?: "missing nightly-ecosystem.yml")
                return
            }
        val topPerms = asStringMap(doc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("nightly-ecosystem.yml: must declare empty top-level permissions: {}")
        }
        val onBlock = asStringMap(doc["on"])
        if (asListOfMaps(onBlock?.get("schedule")).isEmpty()) {
            violations.add("nightly-ecosystem.yml: must declare schedule trigger")
        }
        if (onBlock?.containsKey("pull_request") == true) {
            violations.add("nightly-ecosystem.yml: must not trigger on pull_request")
        }
        val jobs = asStringMap(doc["jobs"]) ?: emptyMap()
        val ecoJob = asStringMap(jobs["ecosystem-checks"])
        if (ecoJob == null) {
            violations.add("nightly-ecosystem.yml: missing ecosystem-checks job")
        } else {
            val steps = stepsByName(ecoJob)
            val setupWith = asStringMap(steps["Setup JDK 25 & Gradle"]?.get("with"))
            val setupUses = steps["Setup JDK 25 & Gradle"]?.get("uses") as? String ?: ""
            if (setupUses != "./.github/actions/setup-jdk-gradle" ||
                (setupWith?.get("cache-read-only") != "true" && setupWith?.get("cache-read-only") != true)
            ) {
                violations.add("nightly-ecosystem.yml: ecosystem-checks must use ./.github/actions/setup-jdk-gradle with cache-read-only: true")
            }
            val demoRun = steps["Run Demo Checks"]?.get("run") as? String ?: ""
            for (demoTask in listOf(
                ":demos:cli-demo:check",
                ":demos:agent-sandbox-demo:check",
                ":demos:vulnerable-web-app:check",
                ":demos:sbob-demo:check",
                ":demos:portal-document-parser:check",
                ":demos:live-corridor-demo:check",
            )) {
                if (demoTask !in demoRun) {
                    violations.add("nightly-ecosystem.yml: Run Demo Checks missing task $demoTask")
                }
            }
            val consumerRun = steps["Verify Packaged Consumers on JDK 25"]?.get("run") as? String ?: ""
            if ("consumerCheck" !in consumerRun) {
                violations.add("nightly-ecosystem.yml: Verify Packaged Consumers on JDK 25 must run consumerCheck")
            }
            for (step in asListOfMaps(ecoJob["steps"])) {
                val run = step["run"] as? String ?: continue
                if (INPUTS_EXPR_RE.containsMatchIn(run)) {
                    violations.add("nightly-ecosystem.yml: must not interpolate inputs.* directly in run:")
                }
            }
        }
        val reportJob = asStringMap(jobs["report-status"])
        if (reportJob == null) {
            violations.add("nightly-ecosystem.yml: missing report-status job")
        } else {
            if (asStringList(reportJob["needs"]) != listOf("ecosystem-checks")) {
                violations.add("nightly-ecosystem.yml: report-status must declare needs: [ecosystem-checks]")
            }
            val reportPerms = asStringMap(reportJob["permissions"]) ?: emptyMap()
            if (reportPerms["issues"] != "write" || "contents" in reportPerms) {
                violations.add("nightly-ecosystem.yml: report-status permissions must include issues: write without contents permissions")
            }
        }
    }

    private data class FuzzTarget(
        val module: String,
        val target: String,
    )

    internal fun validateNightlyFuzzWorkflow(
        repoRoot: Path,
        violations: MutableList<String>,
    ) {
        val workflowPath = repoRoot.resolve(".github/workflows/nightly-fuzz.yml")
        val doc = loadSingleYamlMapping(workflowPath, ".github/workflows/nightly-fuzz.yml")
            .getOrElse {
                violations.add(it.message ?: "missing nightly-fuzz.yml")
                return
            }
        val topPerms = asStringMap(doc["permissions"])
        if (topPerms == null || topPerms.isNotEmpty()) {
            violations.add("nightly-fuzz.yml: must declare empty top-level permissions: {}")
        }
        val onBlock = asStringMap(doc["on"])
        if (asListOfMaps(onBlock?.get("schedule")).isEmpty()) {
            violations.add("nightly-fuzz.yml: must declare schedule trigger")
        }
        if (onBlock?.containsKey("pull_request") == true || onBlock?.containsKey("push") == true) {
            violations.add("nightly-fuzz.yml: must not trigger on pull_request or push")
        }
        val jobs = asStringMap(doc["jobs"]) ?: emptyMap()
        val fuzzJob = asStringMap(jobs["fuzz"])
        if (fuzzJob == null) {
            violations.add("nightly-fuzz.yml: missing fuzz job")
        } else {
            val steps = stepsByName(fuzzJob)
            val setupWith = asStringMap(steps["Setup JDK 25 & Gradle"]?.get("with"))
            val setupUses = steps["Setup JDK 25 & Gradle"]?.get("uses") as? String ?: ""
            if (setupUses != "./.github/actions/setup-jdk-gradle" ||
                (setupWith?.get("cache-read-only") != "true" && setupWith?.get("cache-read-only") != true)
            ) {
                violations.add("nightly-fuzz.yml: fuzz must use ./.github/actions/setup-jdk-gradle with cache-read-only: true")
            }
            for (step in asListOfMaps(fuzzJob["steps"])) {
                val run = step["run"] as? String ?: continue
                if (INPUTS_EXPR_RE.containsMatchIn(run)) {
                    violations.add("nightly-fuzz.yml: must not interpolate inputs.* directly in run:")
                }
            }
            validateFuzzTargetParity(repoRoot, fuzzJob, violations)
        }
        val reportJob = asStringMap(jobs["report-status"])
        if (reportJob == null) {
            violations.add("nightly-fuzz.yml: missing report-status job")
        } else {
            if (asStringList(reportJob["needs"]) != listOf("fuzz")) {
                violations.add("nightly-fuzz.yml: report-status must declare needs: [fuzz]")
            }
            val reportPerms = asStringMap(reportJob["permissions"]) ?: emptyMap()
            if (reportPerms["issues"] != "write" || "contents" in reportPerms) {
                violations.add("nightly-fuzz.yml: report-status permissions must include issues: write without contents permissions")
            }
        }
    }

    private fun validateFuzzTargetParity(
        repoRoot: Path,
        fuzzJob: Map<String, Any?>,
        violations: MutableList<String>,
    ) {
        val include = asListOfMaps(asStringMap(asStringMap(fuzzJob["strategy"])?.get("matrix"))?.get("include"))
        val seenShortNames = mutableSetOf<String>()
        val matrixTargets = mutableSetOf<FuzzTarget>()
        for (entry in include) {
            val module = entry["module"] as? String ?: ""
            val shortName = entry["short_name"] as? String ?: ""
            val target = entry["target"] as? String ?: ""
            val artifactDir = entry["artifact_dir"] as? String ?: ""
            if (shortName.isBlank() || !seenShortNames.add(shortName)) {
                violations.add("nightly-fuzz.yml: duplicate or blank short_name '$shortName'")
            }
            val expectedArtifactDir = module.removePrefix(":").replace(':', '/')
            if (artifactDir != expectedArtifactDir) {
                violations.add("nightly-fuzz.yml: matrix entry '$shortName' artifact_dir '$artifactDir' must equal '$expectedArtifactDir'")
            }
            val fuzzTarget = FuzzTarget(module, target)
            if (!matrixTargets.add(fuzzTarget)) {
                violations.add("nightly-fuzz.yml: duplicate matrix target '$module:$target'")
            }
        }
        val discovered = discoverFuzzTargets(repoRoot)
        for (missing in (discovered - matrixTargets).sortedBy { "${it.module}:${it.target}" }) {
            violations.add("nightly-fuzz.yml: missing @FuzzTest target ${missing.module}:${missing.target}")
        }
        for (stale in (matrixTargets - discovered).sortedBy { "${it.module}:${it.target}" }) {
            violations.add("nightly-fuzz.yml: stale matrix target ${stale.module}:${stale.target} has no matching @FuzzTest")
        }
    }

    private fun discoverFuzzTargets(repoRoot: Path): Set<FuzzTarget> {
        val skippedTopDirs = setOf(".git", ".gradle", "build", "demos", "tests", "docs")
        val packageRe = Regex("""^\s*package\s+([A-Za-z0-9_.]+)""", RegexOption.MULTILINE)
        val classRe = Regex("""^\s*(?:public\s+|internal\s+|final\s+)*class\s+([A-Za-z0-9_]+)""", RegexOption.MULTILINE)
        val ktFuzzRe = Regex("""@FuzzTest(?:\([^)]*\))?\s+fun\s+([A-Za-z0-9_]+)\s*\(""")
        val javaFuzzRe = Regex("""@FuzzTest(?:\([^)]*\))?\s+(?:(?:public|protected|static|final)\s+)*[A-Za-z0-9_<>,\[\]]+\s+([A-Za-z0-9_]+)\s*\(""")
        val targets = mutableSetOf<FuzzTarget>()
        val stream = Files.walk(repoRoot)
        stream.use { paths ->
            for (path in paths) {
                if (!Files.isRegularFile(path)) continue
                val rel = repoRoot.relativize(path).toString().replace('\\', '/')
                if (rel.startsWith("tools/ci/")) continue
                val topDir = rel.substringBefore('/')
                if (topDir in skippedTopDirs || "/build/" in rel || "/.gradle/" in rel) continue
                val srcTestIdx = rel.indexOf("/src/test/")
                if (srcTestIdx <= 0) continue
                val isKt = rel.endsWith(".kt")
                val isJava = rel.endsWith(".java")
                if (!isKt && !isJava) continue
                val text = Files.readString(path)
                if ("@FuzzTest" !in text) continue
                val pkg = packageRe.find(text)?.groupValues?.get(1) ?: continue
                val cls = classRe.find(text)?.groupValues?.get(1) ?: continue
                val module = ":" + rel.substring(0, srcTestIdx).replace('/', ':')
                val methodRe = if (isKt) ktFuzzRe else javaFuzzRe
                for (match in methodRe.findAll(text)) {
                    targets.add(FuzzTarget(module, "$pkg.$cls.${match.groupValues[1]}"))
                }
            }
        }
        return targets
    }

    private fun collectUsesViolations(
        doc: Map<String, Any?>,
        display: String,
        repoRoot: Path,
        verifyLocalTargetsExist: Boolean,
    ): List<String> {
        val violations = mutableListOf<String>()

        fun checkLocalTarget(
            uses: String,
            isWorkflowCall: Boolean,
            label: String,
        ) {
            if (!uses.startsWith("./")) return
            val rel = uses.removePrefix("./")
            if (".." in rel.split("/")) {
                violations.add("$display: $label has local path traversal in uses: $uses")
                return
            }
            if (!verifyLocalTargetsExist) return
            val target = repoRoot.resolve(rel).normalize()
            if (isWorkflowCall) {
                if (!Files.isRegularFile(target)) {
                    violations.add("$display: $label references missing local workflow $uses")
                }
            } else {
                val existsAsDir = Files.isRegularFile(target.resolve("action.yml")) || Files.isRegularFile(target.resolve("action.yaml"))
                val existsAsFile = Files.isRegularFile(target)
                if (!existsAsDir && !existsAsFile) {
                    violations.add("$display: $label references missing local action $uses")
                }
            }
        }

        fun checkUsesEntry(
            uses: Any?,
            isWorkflowCall: Boolean,
            label: String,
        ) {
            val trimmed = (uses as? String)?.trim()
            if (trimmed != null && trimmed.startsWith("./")) {
                checkLocalTarget(trimmed, isWorkflowCall = isWorkflowCall, label = label)
            } else if (!isPinnedUses(uses)) {
                violations.add("$display: $label has unpinned uses: $uses")
            }
        }

        val jobs = asStringMap(doc["jobs"])
        if (jobs != null) {
            for ((jobId, rawJob) in jobs) {
                val job = asStringMap(rawJob) ?: continue
                if ("uses" in job) {
                    checkUsesEntry(job["uses"], isWorkflowCall = true, label = "job '$jobId'")
                }
                val steps = asListOfMaps(job["steps"])
                for ((idx, step) in steps.withIndex()) {
                    if ("uses" !in step) continue
                    val stepName = step["name"] as? String ?: "step[$idx]"
                    checkUsesEntry(step["uses"], isWorkflowCall = false, label = "job '$jobId' ($stepName)")
                }
            }
        }

        val runs = asStringMap(doc["runs"])
        if (runs != null) {
            val steps = asListOfMaps(runs["steps"])
            for ((idx, step) in steps.withIndex()) {
                if ("uses" !in step) continue
                val stepName = step["name"] as? String ?: "runs.steps[$idx]"
                checkUsesEntry(step["uses"], isWorkflowCall = false, label = "composite action ($stepName)")
            }
        }

        return violations
    }

    private fun toStringKeyMap(raw: Map<*, *>): Map<String, Any?> {
        val result = linkedMapOf<String, Any?>()
        for ((k, v) in raw) {
            result[k.toString()] = v
        }
        return result
    }

    private fun asStringMap(raw: Any?): Map<String, Any?>? = (raw as? Map<*, *>)?.let(::toStringKeyMap)

    private fun asListOfMaps(raw: Any?): List<Map<String, Any?>> = (raw as? List<*>)?.mapNotNull(::asStringMap) ?: emptyList()

    private fun asStringList(raw: Any?): List<String> = (raw as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

    private fun asIntOrNull(raw: Any?): Int? =
        when (raw) {
            is Int -> raw
            is Long -> raw.toInt()
            is String -> raw.toIntOrNull()
            else -> null
        }

    private fun stepsByName(rawJob: Any?): Map<String, Map<String, Any?>> {
        val job = asStringMap(rawJob) ?: return emptyMap()
        val result = linkedMapOf<String, Map<String, Any?>>()
        for ((idx, step) in asListOfMaps(job["steps"]).withIndex()) {
            val name = step["name"] as? String ?: "step[$idx]"
            result[name] = step
        }
        return result
    }
}
