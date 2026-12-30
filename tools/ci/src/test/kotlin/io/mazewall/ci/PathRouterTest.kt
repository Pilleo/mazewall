package io.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class PathRouterTest {
    @Test
    fun `safe-skip paths skip native, go, confined, and baseline cleanly`() {
        val safePaths = listOf(
            "docs/architecture/testing-strategy.md",
            "README.md",
            "GETTING_STARTED.md",
            "SECURITY.md",
            "AGENTS.md",
            "CLAUDE.md",
            "CONTRIBUTING.md",
            "LICENSE",
            ".github/dependabot.yml",
            ".github/workflows/_publish-preview.yml",
            ".github/workflows/_release-sbob-cli.yml",
            "jbang-catalog.json",
            ".gitignore",
            ".gitattributes",
            ".editorconfig",
            ".agents/CODE_QUALITY.md",
            "demos/vulnerable-web-app/build.gradle.kts",
            "detekt-rules/src/main/kotlin/Rule.kt",
            "config/detekt/detekt.yml",
            "tests/repository/src/test/kotlin/RepoTest.kt",
            "test-support/containers/build.gradle.kts",
        )
        val decision = PathRouter.classifyPaths(safePaths)
        assertFalse(decision.runNative)
        assertFalse(decision.runGo)
        assertFalse(decision.runConfined)

        val emptyDecision = PathRouter.classifyPaths(emptyList())
        assertFalse(emptyDecision.runNative)
        assertFalse(emptyDecision.runGo)
        assertFalse(emptyDecision.runConfined)
        assertEquals(
            mapOf(
                "native_run" to "false",
                "go_run" to "false",
                "jvm_enricher_run" to "false",
                "ig_enricher_run" to "false",
                "confined_run" to "false",
                "baseline_run" to "false",
                "baseline_tasks" to "",
                "baseline_verify" to "false",
                "integrations_build_logic" to "false",
                "integrations_spring_demos" to "false",
                "integrations_demos" to "false",
                "integrations_consumers" to "false",
                "integrations_tier_e" to "false",
                "integrations_any" to "false",
            ),
            emptyDecision.githubOutputPairs(RoutingScope.ALL).toMap(),
        )
        assertTrue("CI plan" in emptyDecision.summaryLine(RoutingScope.ALL))
    }

    @Test
    fun `confined runs on scripts and infra while skipping portals, profiler, and tier-e`() {
        val noPitPaths = listOf(
            "docs/architecture/testing-strategy.md",
            "README.md",
            ".github/dependabot.yml",
            ".github/workflows/_publish-preview.yml",
            "demos/vulnerable-web-app/build.gradle.kts",
            "detekt-rules/src/main/kotlin/Rule.kt",
            "config/detekt/detekt.yml",
            "infra/dev/Containerfile",
            "tests/repository/src/test/kotlin/RepoTest.kt",
            "profiler/hotspot-agentless/main.go",
            "profiler-jvmti-ebpf/native/src/agent.cpp",
            "scripts/test_ci_required_gate.py",
        )
        val noPit = PathRouter.classifyPaths(noPitPaths)
        assertTrue(noPit.runNative)
        assertTrue(noPit.runGo)
        assertFalse(noPit.runJvmEnricher)
        assertTrue(noPit.runConfined) // infra/ and scripts/ must trigger confined

        val confinedSkipWithNativeAndGo = PathRouter.classifyPaths(
            listOf(
                "portals/build.gradle.kts",
                "portals/runtime/src/main/kotlin/Codec.kt",
                "profiler/src/main/kotlin/Daemon.kt",
                "profiler/hotspot-agentless/main.go",
                "profiler-jvmti-ebpf/native/src/agent.cpp",
                "profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/tierE/TierE.kt",
                "test-support/containers/build.gradle.kts",
            ),
        )
        assertFalse(confinedSkipWithNativeAndGo.runConfined)
        assertTrue(confinedSkipWithNativeAndGo.runNative)
        assertTrue(confinedSkipWithNativeAndGo.runGo)

        val liveNative = PathRouter.classifyPaths(listOf("enforcer/native/src/live_stack_jni.cpp"))
        assertTrue(liveNative.runConfined)
        assertTrue(liveNative.runNative)

        val probeTool = PathRouter.classifyPaths(listOf("enforcer/native/tools/live_manifest_probe.cpp"))
        assertTrue(probeTool.runConfined)
        assertTrue(probeTool.runNative)

        val modeAOnly = PathRouter.classifyPaths(listOf("profiler-jvmti-ebpf/native/src/agent.cpp"))
        assertFalse(modeAOnly.runConfined)
        assertTrue(modeAOnly.runNative)

        val stackSlotNative = PathRouter.classifyPaths(listOf("profiler/native/src/stack_slot_agent.cpp"))
        assertFalse(stackSlotNative.runConfined)
        assertTrue(stackSlotNative.runNative)

        val stackSlotKotlin = PathRouter.classifyPaths(listOf("profiler/src/main/kotlin/io/mazewall/profiler/internal/stackslot/JvmtiStackSlotReader.kt"))
        assertFalse(stackSlotKotlin.runConfined)
        assertTrue(stackSlotKotlin.runNative)

        val enforcerFfi = PathRouter.classifyPaths(listOf("enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrap.kt"))
        assertTrue(enforcerFfi.runNative)
        assertTrue(enforcerFfi.runConfined)
    }

    @Test
    fun `global ci and malformed paths fail closed across all three scopes`() {
        val failClosedEverywhere = listOf(
            "tools/ci/src/main/kotlin/io/mazewall/ci/CiMain.kt",
            "tools/ci/src/main/kotlin/io/mazewall/ci/GitDiff.kt",
            "tools/ci/src/main/kotlin/io/mazewall/ci/GitProcess.kt",
            "tools/ci/src/main/kotlin/io/mazewall/ci/PathRouter.kt",
            "tools/ci/build.gradle.kts",
            "tools/ci/settings.gradle.kts",
            "tools/ci/gradle/libs.versions.toml",
            "tools/ci/gradle.lockfile",
            ".github/actions/setup-jdk-gradle/action.yml",
            ".github/workflows/ci.yml",
            "docs/../enforcer/Foo.kt",
            "docs/../enforcer/README.md",
            "../escape",
            "/absolute/path",
            "",
        )
        for (path in failClosedEverywhere) {
            val d = PathRouter.classifyPaths(listOf(path))
            assertTrue(d.runNative, "Expected native=true for $path")
            assertTrue(d.runGo, "Expected go=true for $path")
            assertTrue(d.runJvmEnricher, "Expected jvm_enricher=true for $path")
            assertTrue(d.runIgEnricher, "Expected ig_enricher=true for $path")
            assertTrue(d.runConfined, "Expected confined=true for $path")
        }

        val ciToolSafeSkips = listOf(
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
            "tools/ci/src/test/kotlin/io/mazewall/ci/PathRouterTest.kt",
        )
        for (path in ciToolSafeSkips) {
            val d = PathRouter.classifyPaths(listOf(path))
            assertFalse(d.runNative, "Expected native=false for $path")
            assertFalse(d.runGo, "Expected go=false for $path")
            assertFalse(d.runJvmEnricher, "Expected jvm_enricher=false for $path")
            assertFalse(d.runIgEnricher, "Expected ig_enricher=false for $path")
            assertFalse(d.runConfined, "Expected confined=false for $path")
            assertEquals(emptyList<BaselineKernelTarget>(), d.baselineKernelTasks, "Expected no baseline kernel tasks for $path")
            assertFalse(d.runBuildLogic || d.runSpringDemos || d.runConsumers || d.runTierE, "Expected no integration flags for $path")
        }

        val platformAndGlobal = listOf(
            "platform/src/main/kotlin/Foo.kt",
            "test-support/shared/src/main/kotlin/Helper.kt",
            "test-support/native-fixtures/src/main/kotlin/Fixture.kt",
            "enforcer/native/include/live_stack_context_abi.h",
            "build-logic/src/main/kotlin/mazewall.pitest-conventions.gradle.kts",
            "gradle/libs.versions.toml",
            "build.gradle.kts",
            "settings.gradle.kts",
            "gradle.properties",
            "gradle.lockfile",
            "settings-gradle.lockfile",
            "new-module/src/main/kotlin/Unexpected.kt",
            "unknown-root-file.txt",
        )
        for (path in platformAndGlobal) {
            val d = PathRouter.classifyPaths(listOf(path))
            assertTrue(d.runConfined, "Expected confined=true for $path")
        }
        assertTrue(PathRouter.classifyPaths(listOf("enforcer/native/include/abi.h")).runNative)
        assertTrue(PathRouter.classifyPaths(listOf("platform/src/main/java/io/mazewall/ffi/internal/LiveStackBootstrap.java")).runNative)
        assertTrue(PathRouter.classifyPaths(listOf("platform/src/main/java/io/mazewall/ffi/internal/ProductionDeploymentVerifier.java")).runNative)
        assertFalse(PathRouter.classifyPaths(listOf("platform/src/main/kotlin/Foo.kt")).runNative)
    }

    @Test
    fun `enforcer profiler sbob and portals runtime closures route confined and baseline correctly`() {
        assertTrue(PathRouter.classifyPaths(listOf("enforcer/src/confinedIntegrationTest/kotlin/ConfinedTest.kt")).runConfined)

        val sbobSchema = PathRouter.classifyPaths(listOf("sbob/schema/src/main/kotlin/Schema.kt"))
        assertFalse(sbobSchema.runConfined)
        assertEquals(
            listOf(
                BaselineKernelTarget.PROFILER,
                BaselineKernelTarget.TESTING,
                BaselineKernelTarget.SBOB_AGENT,
                BaselineKernelTarget.SBOB_SPRING_BOOT,
                BaselineKernelTarget.SBOB_ADAPTERS,
            ),
            sbobSchema.baselineKernelTasks,
        )
        assertFalse(sbobSchema.verifyBaselineResults)
        assertFalse(sbobSchema.runBuildLogic)
        assertTrue(sbobSchema.runSpringDemos)
        assertFalse(sbobSchema.runDemos || sbobSchema.runConsumers)

        val sbobCore = PathRouter.classifyPaths(listOf("sbob/core/src/main/kotlin/Core.kt"))
        assertFalse(sbobCore.runConfined)
        assertEquals(
            listOf(
                BaselineKernelTarget.SBOB_AGENT,
                BaselineKernelTarget.SBOB_SPRING_BOOT,
                BaselineKernelTarget.SBOB_ADAPTERS,
            ),
            sbobCore.baselineKernelTasks,
        )
        assertFalse(sbobCore.verifyBaselineResults)
        assertFalse(sbobCore.runBuildLogic || sbobCore.runConsumers)
        assertTrue(sbobCore.runSpringDemos)

        val sbobConsumer = PathRouter.classifyPaths(listOf("tests/consumers/sbob-plugin/build.gradle"))
        assertTrue(sbobConsumer.runSpringDemos)
        assertFalse(sbobConsumer.runBuildLogic || sbobConsumer.runConsumers)

        val d = PathRouter.classifyPaths(listOf("portals/runtime/Codec.kt", "profiler/src/main/kotlin/Profiler.kt"))
        assertFalse(d.runConfined)
    }

    @Test
    fun `strict utf8 helper rejects invalid byte sequences and handles empty input`() {
        assertEquals(emptyList<String>(), splitNullDelimitedStrictUtf8(ByteArray(0)).getOrThrow())
        assertEquals(listOf("a.kt", "spacy café.kt"), splitNullDelimitedStrictUtf8("a.kt\u0000spacy café.kt\u0000".toByteArray(Charsets.UTF_8)).getOrThrow())
        assertTrue(splitNullDelimitedStrictUtf8(byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00)).isFailure)
    }

    @Test
    fun `git merge diff fails closed on non-pr wrong sha single parent and handles renames and unicode`(
        @TempDir tempDir: Path,
    ) {
        val repo = TestGitRepo.create(tempDir.resolve("repo"), mapOf("docs/a.md" to "hello\n", "enforcer/Foo.kt" to "class Foo\n"))
        val prHeadDocs = repo.commitOnBranch("pr-docs") {
            Files.writeString(it.resolve("docs/a.md"), "updated\n")
            Files.createDirectories(it.resolve("portals/runtime"))
            Files.writeString(it.resolve("portals/runtime/Codec.kt"), "class Codec\n")
        }
        repo.mergeNoFf("pr-docs")

        // Docs + portals/runtime verified merge skips confined, native, go.
        val docsDecision = PathRouter.classify(GitDiff.resolvePrMergeDiff("pull_request", prHeadDocs, repo.root))
        assertFalse(docsDecision.runConfined)
        assertFalse(docsDecision.runNative)
        assertFalse(docsDecision.runGo)

        // Non-PR push, wrong SHA, empty SHA, missing repo fail closed.
        for (diff in listOf(
            GitDiff.resolvePrMergeDiff("push", prHeadDocs, repo.root),
            GitDiff.resolvePrMergeDiff("pull_request", "deadbeef", repo.root),
            GitDiff.resolvePrMergeDiff("pull_request", "", repo.root),
            GitDiff.resolvePrMergeDiff("pull_request", prHeadDocs, tempDir.resolve("missing")),
        )) {
            assertTrue(diff is PrDiffResult.FailClosed)
            val d = PathRouter.classify(diff)
            assertTrue(d.runNative && d.runGo && d.runConfined)
        }

        // Empty diff (merge commit with identical tree) produces empty Verified paths.
        val emptyPrHead = repo.commitEmptyOnBranch("pr-empty")
        repo.mergeNoFf("pr-empty")
        val emptyDiff = GitDiff.resolvePrMergeDiff("pull_request", emptyPrHead, repo.root)
        assertEquals(PrDiffResult.Verified(emptyList()), emptyDiff)
        val emptyDecision = PathRouter.classify(emptyDiff)
        assertFalse(emptyDecision.runNative || emptyDecision.runGo || emptyDecision.runConfined)

        // Rename out of enforcer triggers enforcer baseline; Unicode+space path triggers confined & enforcer baseline.
        val renamePrHead = repo.commitOnBranch("pr-rename") { r ->
            Files.move(r.resolve("enforcer/Foo.kt"), r.resolve("docs/Foo.md"))
            Files.writeString(r.resolve("enforcer/spacy café.kt"), "class Spacy\n")
        }
        repo.mergeNoFf("pr-rename")
        val renameDecision = PathRouter.classify(GitDiff.resolvePrMergeDiff("pull_request", renamePrHead, repo.root))
        assertTrue(renameDecision.runConfined)
        assertEquals(listOf(BaselineKernelTarget.FULL), renameDecision.baselineKernelTasks)

        // Single-parent HEAD fails closed.
        repo.git("checkout", prHeadDocs)
        assertTrue(GitDiff.resolvePrMergeDiff("pull_request", prHeadDocs, repo.root) is PrDiffResult.FailClosed)
    }

    @Test
    fun `non-source markdown skips gated lanes while source markdown remains gated`() {
        val nonSourceDocs = listOf(
            "enforcer/README.md",
            "enforcer/AGENTS.md",
            "platform/AGENTS.md",
            "profiler/README.md",
            "profiler-jvmti-ebpf/native/README.md",
            "profiler/hotspot-agentless/README.md",
            "profiler/jvm-enricher/README.md",
            "portals/runtime/AGENTS.md",
            "CHANGELOG.md",
            "STABILITY.md",
        )
        val docDecision = PathRouter.classifyPaths(nonSourceDocs)
        assertFalse(docDecision.runNative)
        assertFalse(docDecision.runGo)
        assertFalse(docDecision.runConfined)

        val enforcerSrcMd = PathRouter.classifyPaths(listOf("enforcer/src/test/resources/fixture.md"))
        assertTrue(enforcerSrcMd.runConfined)
        assertEquals(listOf(BaselineKernelTarget.FULL), enforcerSrcMd.baselineKernelTasks)

        val rootSrcMd = PathRouter.classifyPaths(listOf("src/fixture.md"))
        assertTrue(rootSrcMd.runConfined)
        assertEquals(listOf(BaselineKernelTarget.FULL), rootSrcMd.baselineKernelTasks)
    }

    @Test
    fun `baseline-kernel routes safe-skip, module-scoped closures, and fail-closed inputs`() {
        val safeSkipDecision = PathRouter.classifyPaths(
            listOf(
                "docs/architecture/testing-strategy.md",
                "enforcer/README.md",
                "demos/cli-demo/src/main/kotlin/Main.kt",
                "integrations/spring/mazewall-spring-boot/src/main/kotlin/AutoConfig.kt",
                "detekt-rules/src/main/kotlin/Rule.kt",
                "config/detekt/detekt.yml",
                "tests/consumers/kotlin-api/src/main/kotlin/Consumer.kt",
                "portals/codegen/src/main/kotlin/Gen.kt",
                "profiler/hotspot-agentless/main.go",
                "profiler-jvmti-ebpf/native/src/agent.cpp",
                "profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/tierE/TierE.kt",
            ),
        )
        assertEquals(emptyList<BaselineKernelTarget>(), safeSkipDecision.baselineKernelTasks)
        assertFalse(safeSkipDecision.verifyBaselineResults)
        assertEquals(
            listOf("run" to "false", "tasks" to "", "verify_baseline" to "false"),
            safeSkipDecision.githubOutputPairs(RoutingScope.BASELINE_KERNEL),
        )

        val testingOnly = PathRouter.classifyPaths(listOf("testing/src/main/kotlin/io/mazewall/testing/api/TestProfiler.kt"))
        assertEquals(listOf(BaselineKernelTarget.TESTING), testingOnly.baselineKernelTasks)
        assertFalse(testingOnly.verifyBaselineResults)
        assertFalse(testingOnly.runConfined)
        assertFalse(testingOnly.runSpringDemos)
        assertTrue(testingOnly.runDemos)
        assertTrue(testingOnly.runConsumers)
        assertFalse(testingOnly.runTierE)
        assertEquals(
            listOf("run" to "true", "tasks" to ":testing:kernelCheck", "verify_baseline" to "false"),
            testingOnly.githubOutputPairs(RoutingScope.BASELINE_KERNEL),
        )

        val profilerOnly = PathRouter.classifyPaths(listOf("profiler/src/main/kotlin/Profiler.kt"))
        assertEquals(listOf(BaselineKernelTarget.PROFILER, BaselineKernelTarget.TESTING), profilerOnly.baselineKernelTasks)
        assertFalse(profilerOnly.verifyBaselineResults)
        assertEquals(
            listOf("run" to "true", "tasks" to ":profiler:kernelCheck :testing:kernelCheck", "verify_baseline" to "false"),
            profilerOnly.githubOutputPairs(RoutingScope.BASELINE_KERNEL),
        )

        val workloadAndContainers = PathRouter.classifyPaths(
            listOf("profiler-jvmti-ebpf/native/tests/TierEAllTargetWorkload.java", "test-support/containers/Container.kt"),
        )
        assertEquals(listOf(BaselineKernelTarget.PROFILER, BaselineKernelTarget.TESTING), workloadAndContainers.baselineKernelTasks)
        assertFalse(workloadAndContainers.verifyBaselineResults)

        val portalsRuntime = PathRouter.classifyPaths(listOf("portals/runtime/src/main/kotlin/Broker.kt"))
        assertEquals(listOf(BaselineKernelTarget.PORTALS_WORKER, BaselineKernelTarget.PORTALS_RUNTIME), portalsRuntime.baselineKernelTasks)
        assertFalse(portalsRuntime.verifyBaselineResults)

        val portalsWorker = PathRouter.classifyPaths(listOf("portals/worker/src/main/kotlin/Worker.kt"))
        assertEquals(listOf(BaselineKernelTarget.PORTALS_WORKER, BaselineKernelTarget.PORTALS_RUNTIME), portalsWorker.baselineKernelTasks)
        assertFalse(portalsWorker.verifyBaselineResults)

        for (sbobKernelPath in listOf(
            "sbob/annotations/src/main/java/io/mazewall/sbob/annotations/SbobScope.java",
            "sbob/core/src/main/kotlin/Core.kt",
            "sbob/runtime/src/main/kotlin/Runtime.kt",
            "sbob/agent/src/main/kotlin/Agent.kt",
            "sbob/spring-boot/src/main/kotlin/AutoConfig.kt",
            "sbob/adapters/src/main/kotlin/Adapter.kt",
            "sbob/micronaut/src/main/java/io/mazewall/sbob/micronaut/SbobMicronautStageK1Listener.java",
        )) {
            val sbobDecision = PathRouter.classifyPaths(listOf(sbobKernelPath))
            assertEquals(
                listOf(
                    BaselineKernelTarget.SBOB_AGENT,
                    BaselineKernelTarget.SBOB_SPRING_BOOT,
                    BaselineKernelTarget.SBOB_ADAPTERS,
                ),
                sbobDecision.baselineKernelTasks,
                "Expected :sbob:agent:kernelCheck, :sbob:spring-boot:kernelCheck, and :sbob:adapters:kernelCheck for $sbobKernelPath",
            )
            assertFalse(sbobDecision.verifyBaselineResults)
            assertFalse(sbobDecision.runConfined)
            assertTrue(sbobDecision.runSpringDemos)
        }

        val combinedScoped = PathRouter.classifyPaths(
            listOf("profiler/src/main/kotlin/Profiler.kt", "portals/build.gradle.kts", "sbob/agent/src/main/kotlin/Agent.kt"),
        )
        assertEquals(
            listOf(
                BaselineKernelTarget.PROFILER,
                BaselineKernelTarget.TESTING,
                BaselineKernelTarget.PORTALS_WORKER,
                BaselineKernelTarget.PORTALS_RUNTIME,
                BaselineKernelTarget.SBOB_AGENT,
                BaselineKernelTarget.SBOB_SPRING_BOOT,
                BaselineKernelTarget.SBOB_ADAPTERS,
            ),
            combinedScoped.baselineKernelTasks,
        )
        assertFalse(combinedScoped.verifyBaselineResults)

        for (fullTrigger in listOf(
            "enforcer/src/main/kotlin/Policy.kt",
            "test-support/enforcer-fixtures/src/main/kotlin/Fix.kt",
            "platform/src/main/kotlin/Native.kt",
            "infra/dev/Containerfile",
            "scripts/run_containerized_tests.sh",
            "build-logic/src/main/kotlin/BuildPolicy.kt",
            "gradle/libs.versions.toml",
            "tools/ci/src/main/kotlin/io/mazewall/ci/CiMain.kt",
            "enforcer/native/include/abi.h",
            "unexpected-root.txt",
            "../escape",
        )) {
            val d = PathRouter.classifyPaths(listOf(fullTrigger))
            assertEquals(listOf(BaselineKernelTarget.FULL), d.baselineKernelTasks, "Expected :kernelCheck for $fullTrigger")
            assertTrue(d.verifyBaselineResults, "Expected verify_baseline=true for $fullTrigger")
        }

        val failClosed = PathRouter.classify(PrDiffResult.FailClosed("non-PR"))
        assertEquals(listOf(BaselineKernelTarget.FULL), failClosed.baselineKernelTasks)
        assertTrue(failClosed.verifyBaselineResults)
        assertTrue(failClosed.runBuildLogic && failClosed.runSpringDemos && failClosed.runConsumers)
    }

    @Test
    fun `integrations scope routes build-logic, spring-demos, consumers, and safe-skips fail-closed`() {
        val safeSkip = PathRouter.classifyPaths(
            listOf(
                "docs/architecture/testing-strategy.md",
                "README.md",
                "infra/dev/Containerfile",
                "scripts/ci_cache_key.sh",
                "profiler/hotspot-agentless/main.go",
                "profiler-jvmti-ebpf/README.md",
                ".github/workflows/_publish-preview.yml",
                ".github/workflows/_release-sbob-cli.yml",
                "jbang-catalog.json",
            ),
        )
        assertEquals(
            listOf(
                "build_logic" to "false",
                "spring_demos" to "false",
                "demos" to "false",
                "consumers" to "false",
                "tier_e" to "false",
                "any" to "false",
            ),
            safeSkip.githubOutputPairs(RoutingScope.INTEGRATIONS),
        )

        val tierEOnly = PathRouter.classifyPaths(listOf("profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/tierE/TierE.kt"))
        assertEquals(
            listOf(
                "build_logic" to "false",
                "spring_demos" to "false",
                "demos" to "false",
                "consumers" to "false",
                "tier_e" to "true",
                "any" to "true",
            ),
            tierEOnly.githubOutputPairs(RoutingScope.INTEGRATIONS),
        )
        assertFalse(tierEOnly.runNative || tierEOnly.runGo || tierEOnly.runJvmEnricher || tierEOnly.runConfined)
        assertEquals(emptyList<BaselineKernelTarget>(), tierEOnly.baselineKernelTasks)

        val nativeSrcOnly = PathRouter.classifyPaths(listOf("profiler-jvmti-ebpf/native/src/agent.cpp"))
        assertTrue(nativeSrcOnly.runNative && nativeSrcOnly.runTierE)
        assertFalse(nativeSrcOnly.runBuildLogic || nativeSrcOnly.runSpringDemos || nativeSrcOnly.runConsumers || nativeSrcOnly.runConfined)

        for (tierETrigger in listOf(
            "platform/src/main/kotlin/Native.kt",
            "enforcer/src/main/kotlin/Policy.kt",
            "profiler/src/main/kotlin/Profiler.kt",
            "build-logic/src/main/kotlin/BuildPolicy.kt",
            "detekt-rules/src/main/kotlin/Rule.kt",
        )) {
            assertTrue(PathRouter.classifyPaths(listOf(tierETrigger)).runTierE, "Expected runTierE=true for $tierETrigger")
        }

        for (tierESkip in listOf(
            "demos/cli-demo/src/main/kotlin/Main.kt",
            "portals/runtime/src/main/kotlin/Codec.kt",
            "sbob/core/src/main/kotlin/Core.kt",
            "tests/consumers/kotlin-api/build.gradle",
            "profiler/hotspot-agentless/main.go",
            "profiler/jvm-enricher/cmd/mw-jvm-enricher/main.go",
            "profiler-jvmti-ebpf/README.md",
        )) {
            assertFalse(PathRouter.classifyPaths(listOf(tierESkip)).runTierE, "Expected runTierE=false for $tierESkip")
        }

        assertTrue(PathRouter.classify(PrDiffResult.FailClosed("non-PR")).runTierE)

        val consumerOnly = PathRouter.classifyPaths(listOf("tests/consumers/kotlin-api/build.gradle"))
        assertFalse(consumerOnly.runBuildLogic || consumerOnly.runSpringDemos || consumerOnly.runDemos)
        assertTrue(consumerOnly.runConsumers)

        val demosOnly = PathRouter.classifyPaths(listOf("demos/cli-demo/src/main/kotlin/Main.kt"))
        assertFalse(demosOnly.runBuildLogic || demosOnly.runSpringDemos || demosOnly.runConsumers)
        assertTrue(demosOnly.runDemos)

        val coreModule = PathRouter.classifyPaths(listOf("enforcer/src/main/kotlin/Policy.kt"))
        assertFalse(coreModule.runBuildLogic || coreModule.runDemos || coreModule.runConsumers)
        assertTrue(coreModule.runSpringDemos)

        val buildLogic = PathRouter.classifyPaths(listOf("build-logic/src/main/kotlin/BuildPolicy.kt"))
        assertTrue(buildLogic.runBuildLogic && buildLogic.runSpringDemos && buildLogic.runTierE)
        assertFalse(buildLogic.runDemos || buildLogic.runConsumers)

        for (allTrue in listOf(
            "tools/ci/src/main/kotlin/io/mazewall/ci/PathRouter.kt",
            ".github/workflows/ci.yml",
            "unexpected-root.txt",
            "../escape",
        )) {
            val d = PathRouter.classifyPaths(listOf(allTrue))
            assertTrue(
                d.runBuildLogic && d.runSpringDemos && d.runDemos && d.runConsumers && d.runTierE,
                "Expected all integration flags true for $allTrue",
            )
        }
    }

    @Test
    fun `every concrete path and directory referenced by PathRouter exists in the repository`() {
        var root = Path.of(".").toAbsolutePath().normalize()
        while (!Files.exists(root.resolve(".git"))) {
            root = root.parent ?: error("Unable to locate repo root")
        }
        val expectedPaths =
            listOf(
                "tools/ci/",
                ".github/actions/",
                ".github/workflows/ci.yml",
                ".github/workflows/cache-cleanup.yml",
                ".github/workflows/ci-perf-report.yml",
                ".github/workflows/nightly-ecosystem.yml",
                ".github/workflows/nightly-mutation.yml",
                ".github/workflows/_publish-preview.yml",
                ".github/workflows/_release-sbob-cli.yml",
                "docs/",
                ".agents/",
                "infra/",
                "scripts/",
                "profiler/hotspot-agentless/",
                "profiler/jvm-enricher/",
                "profiler-jvmti-ebpf/",
                "profiler-jvmti-ebpf/native/",
                "enforcer/native/",
                "enforcer/native/include/",
                "profiler-jvmti-ebpf/native/tests/TierEAllTargetWorkload.java",
                "platform/src/main/java/io/mazewall/ffi/internal/LiveStackBootstrap.java",
                "platform/src/main/java/io/mazewall/ffi/internal/ProductionDeploymentVerifier.java",
                "platform/",
                "test-support/shared/",
                "test-support/native-fixtures/",
                "build-logic/",
                "gradle/",
                "build.gradle.kts",
                "settings.gradle.kts",
                "gradle.properties",
                "gradle.lockfile",
                "settings-gradle.lockfile",
                "gradlew",
                "gradlew.bat",
                "enforcer/",
                "sbob/core/",
                "sbob/schema/",
                "sbob/runtime/",
                "sbob/agent/",
                "sbob/spring-boot/",
                "sbob/gradle-plugin/",
                "sbob/",
                "test-support/enforcer-fixtures/",
                "portals/build.gradle.kts",
                "portals/gradle.lockfile",
                "demos/",
                "integrations/spring/",
                "detekt-rules/",
                "config/",
                "tests/",
                "portals/codegen/",
                "portals/worker/",
                "portals/runtime/",
                "test-support/containers/",
                ".github/dependabot.yml",
                ".gitignore",
                ".gitattributes",
                ".editorconfig",
                "LICENSE",
                "README.md",
                "GETTING_STARTED.md",
                "SECURITY.md",
                "AGENTS.md",
                "jbang-catalog.json",
            )
        val outcome = GitProcess.runGit(root, "-c", "core.quotePath=false", "ls-files", "-z")
        assertEquals(0, outcome.exitCode, "git ls-files failed")
        val trackedFiles = splitNullDelimitedStrictUtf8(outcome.stdout).getOrThrow().toSet()
        for (rel in expectedPaths) {
            val matched =
                if (rel.endsWith("/")) {
                    trackedFiles.any { it.startsWith(rel) }
                } else {
                    rel in trackedFiles
                }
            assertTrue(matched, "Stale PathRouter reference in git index: $rel")
        }
    }

    @Test
    fun `jvm-enricher routes strictly to jvm_enricher_run without triggering Kotlin profiler or Go agentless lanes`() {
        val enricherOnly = PathRouter.classifyPaths(listOf("profiler/jvm-enricher/cmd/mw-jvm-enricher/main.go"))
        assertTrue(enricherOnly.runJvmEnricher)
        assertFalse(enricherOnly.runGo)
        assertFalse(enricherOnly.runNative)
        assertFalse(enricherOnly.runConfined)
        assertEquals(emptyList<BaselineKernelTarget>(), enricherOnly.baselineKernelTasks)
        assertEquals(
            mapOf(
                "build_logic" to "false",
                "spring_demos" to "false",
                "demos" to "false",
                "consumers" to "false",
                "tier_e" to "false",
                "any" to "false",
            ),
            enricherOnly.githubOutputPairs(RoutingScope.INTEGRATIONS).toMap(),
        )
        assertEquals(
            mapOf("native" to "false", "go" to "false", "jvm_enricher" to "true", "ig_enricher" to "false"),
            enricherOnly.githubOutputPairs(RoutingScope.NATIVE_GO).toMap(),
        )

        val igEnricherOnly = PathRouter.classifyPaths(listOf("profiler/ig-enricher/cmd/mw-ig-enricher/main.go"))
        assertTrue(igEnricherOnly.runIgEnricher)
        assertFalse(igEnricherOnly.runJvmEnricher || igEnricherOnly.runGo || igEnricherOnly.runNative || igEnricherOnly.runConfined)
        assertEquals(emptyList<BaselineKernelTarget>(), igEnricherOnly.baselineKernelTasks)
        assertEquals(
            mapOf(
                "build_logic" to "false",
                "spring_demos" to "false",
                "demos" to "false",
                "consumers" to "false",
                "tier_e" to "false",
                "any" to "false",
            ),
            igEnricherOnly.githubOutputPairs(RoutingScope.INTEGRATIONS).toMap(),
        )
        assertEquals(
            mapOf("native" to "false", "go" to "false", "jvm_enricher" to "false", "ig_enricher" to "true"),
            igEnricherOnly.githubOutputPairs(RoutingScope.NATIVE_GO).toMap(),
        )

        val coreOnly = PathRouter.classifyPaths(listOf("profiler/enricher-core/aggregate/aggregator.go"))
        assertTrue(coreOnly.runJvmEnricher)
        assertTrue(coreOnly.runIgEnricher)
        assertFalse(coreOnly.runGo || coreOnly.runNative || coreOnly.runConfined)
        assertEquals(emptyList<BaselineKernelTarget>(), coreOnly.baselineKernelTasks)
        assertEquals(
            mapOf(
                "build_logic" to "false",
                "spring_demos" to "false",
                "demos" to "false",
                "consumers" to "false",
                "tier_e" to "false",
                "any" to "false",
            ),
            coreOnly.githubOutputPairs(RoutingScope.INTEGRATIONS).toMap(),
        )
        assertEquals(
            mapOf("native" to "false", "go" to "false", "jvm_enricher" to "true", "ig_enricher" to "true"),
            coreOnly.githubOutputPairs(RoutingScope.NATIVE_GO).toMap(),
        )

        val ciTrigger = PathRouter.classifyPaths(listOf("tools/ci/src/main/kotlin/io/mazewall/ci/PathRouter.kt"))
        assertTrue(ciTrigger.runIgEnricher && ciTrigger.runJvmEnricher && ciTrigger.runGo && ciTrigger.runNative)
    }
}
