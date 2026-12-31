package dev.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class WorkflowValidatorTest {
    private val repoRoot: Path by lazy {
        val cwd = Path.of("").toAbsolutePath().normalize()
        if (Files.isDirectory(cwd.resolve(".github"))) cwd else cwd.parent.parent
    }

    @Test
    fun `actual repository workflows composite actions and policy pass`() {
        val (count, yamlViolations) = WorkflowValidator.validateWorkflowFiles(repoRoot)
        assertTrue(count >= 4, "Expected at least 4 workflow/action files, found $count")
        assertEquals(emptyList<String>(), yamlViolations)
        assertEquals(emptyList<String>(), WorkflowValidator.validateRepoPolicy(repoRoot))
    }

    @Test
    fun `unpinned step job composite docker duplicate-key and secret references fail`(
        @TempDir tempDir: Path,
    ) {
        val unpinnedStep = tempDir.resolve("unpinned-step.yml")
        Files.writeString(
            unpinnedStep,
            "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n",
        )
        val (_, stepErr) = WorkflowValidator.validateWorkflowFiles(tempDir, listOf(unpinnedStep))
        assertTrue(stepErr.single().contains("actions/checkout@v6"))

        val unpinnedJob = tempDir.resolve("unpinned-job.yml")
        Files.writeString(
            unpinnedJob,
            "name: test\non: push\njobs:\n  reusable:\n    uses: org/repo/.github/workflows/ci.yml@main\n",
        )
        val (_, jobErr) = WorkflowValidator.validateWorkflowFiles(tempDir, listOf(unpinnedJob))
        assertTrue(jobErr.single().contains("org/repo/.github/workflows/ci.yml@main"))

        val dockerTag = tempDir.resolve("docker-tag.yml")
        Files.writeString(
            dockerTag,
            "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker://alpine:latest\n",
        )
        assertFalse(WorkflowValidator.validateWorkflowFiles(tempDir, listOf(dockerTag)).second.isEmpty())

        val dockerSha = tempDir.resolve("docker-sha.yml")
        Files.writeString(
            dockerSha,
            "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker://alpine@sha256:${"0".repeat(64)}\n",
        )
        assertEquals(emptyList<String>(), WorkflowValidator.validateWorkflowFiles(tempDir, listOf(dockerSha)).second)

        val dupKeys = tempDir.resolve("dup.yml")
        Files.writeString(dupKeys, "name: a\nname: b\n")
        assertFalse(WorkflowValidator.validateWorkflowFiles(tempDir, listOf(dupKeys)).second.isEmpty())

        val multiDoc = tempDir.resolve("multi.yml")
        Files.writeString(multiDoc, "---\na: 1\n---\nb: 2\n")
        assertFalse(WorkflowValidator.validateWorkflowFiles(tempDir, listOf(multiDoc)).second.isEmpty())

        // Composite action referencing secrets or unpinned step or missing local action fails in repo discovery.
        val badRepo = tempDir.resolve("bad-repo")
        Files.createDirectories(badRepo.resolve(".github/workflows"))
        Files.createDirectories(badRepo.resolve(".github/actions/bad"))
        Files.writeString(
            badRepo.resolve(".github/workflows/ci.yml"),
            "name: ci\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./../escape\n      - uses: ./.github/actions/missing\n",
        )
        Files.writeString(
            badRepo.resolve(".github/actions/bad/action.yml"),
            "name: bad\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v6\n    - shell: bash\n      run: echo \${{ secrets.NOPE }}\n",
        )
        val (_, discoveredErrors) = WorkflowValidator.validateWorkflowFiles(badRepo)
        assertTrue(discoveredErrors.any { "traversal" in it })
        assertTrue(discoveredErrors.any { "missing local action" in it })
        assertTrue(discoveredErrors.any { "actions/checkout@v6" in it })
        assertTrue(discoveredErrors.any { "secrets" in it })
    }

    @Test
    fun `setup-jdk-gradle policy requires default-branch read-only fallback, strict-match, and TestKit cache exclusion`() {
        fun actionDoc(
            readOnlyExpr: String,
            strictMatchExpr: String?,
            excludes: String?,
            cacheKeyJobExpr: String? = "\${{ inputs.cache-read-only == 'true' && 'core-quality' || '' }}",
        ): Map<String, Any?> {
            val withMap = linkedMapOf<String, Any?>("cache-read-only" to readOnlyExpr)
            if (strictMatchExpr != null) {
                withMap["gradle-home-cache-strict-match"] = strictMatchExpr
            }
            if (excludes != null) {
                withMap["gradle-home-cache-excludes"] = excludes
            }
            val step = linkedMapOf<String, Any?>(
                "name" to "Setup Gradle",
                "with" to withMap,
            )
            if (cacheKeyJobExpr != null) {
                step["env"] = mapOf("GRADLE_BUILD_ACTION_CACHE_KEY_JOB" to cacheKeyJobExpr)
            }
            return mapOf(
                "runs" to mapOf(
                    "steps" to listOf(step),
                ),
            )
        }

        val validStrictMatch =
            "\${{ inputs.cache-read-only != 'true' && (github.event_name == 'push' && github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch) }}"
        val validReadOnly =
            "\${{ inputs.cache-read-only == 'true' || !(github.event_name == 'push' && github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch) }}"

        val validViolations = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                validReadOnly,
                validStrictMatch,
                "  caches/mazewall-test-kit  \ncaches/keyrings\n",
            ),
            validViolations,
        )
        assertEquals(emptyList<String>(), validViolations)

        val prAllowed = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                "\${{ inputs.cache-read-only == 'true' || !((github.event_name == 'push' && github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch) || (github.event_name == 'pull_request' && !github.event.pull_request.head.repo.fork && github.actor != 'dependabot[bot]')) }}",
                validStrictMatch,
                "caches/mazewall-test-kit",
            ),
            prAllowed,
        )
        assertTrue(prAllowed.single().contains("cache-read-only"))

        val missingReadOnly = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc("false", validStrictMatch, "caches/mazewall-test-kit"),
            missingReadOnly,
        )
        assertTrue(missingReadOnly.single().contains("cache-read-only"))

        val missingStrictMatch = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(validReadOnly, null, "caches/mazewall-test-kit"),
            missingStrictMatch,
        )
        assertTrue(missingStrictMatch.single().contains("gradle-home-cache-strict-match"))

        val looseStrictMatch = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                validReadOnly,
                "\${{ inputs.cache-read-only != 'true' && (github.event.repository.default_branch || github.event_name == 'pull_request') }}",
                "caches/mazewall-test-kit",
            ),
            looseStrictMatch,
        )
        assertTrue(looseStrictMatch.single().contains("gradle-home-cache-strict-match"))

        val missingExcludes = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                validReadOnly,
                validStrictMatch,
                "caches/keyrings\n",
            ),
            missingExcludes,
        )
        assertTrue(missingExcludes.single().contains("caches/mazewall-test-kit"))

        val missingCacheKeyJob = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                validReadOnly,
                validStrictMatch,
                "caches/mazewall-test-kit",
                cacheKeyJobExpr = null,
            ),
            missingCacheKeyJob,
        )
        assertTrue(missingCacheKeyJob.single().contains("GRADLE_BUILD_ACTION_CACHE_KEY_JOB"))

        val unguardedCacheKeyJob = mutableListOf<String>()
        WorkflowValidator.validateSetupJdkGradleAction(
            actionDoc(
                validReadOnly,
                validStrictMatch,
                "caches/mazewall-test-kit",
                cacheKeyJobExpr = "core-quality",
            ),
            unguardedCacheKeyJob,
        )
        assertTrue(unguardedCacheKeyJob.single().contains("GRADLE_BUILD_ACTION_CACHE_KEY_JOB"))
    }

    @Test
    fun `run-ci-tool action must expose every PathRouter output and every output referenced by ci jobs`() {
        val fakeCiJobs =
            mapOf(
                "integrations-and-consumers" to
                    mapOf(
                        "steps" to
                            listOf(
                                mapOf("id" to "changes", "uses" to "./.github/actions/run-ci-tool"),
                                mapOf("name" to "Gated", "if" to "steps.changes.outputs.any == 'true'"),
                            ),
                    ),
            )
        val validOutputs =
            listOf(
                "native",
                "jvm_enricher",
                "run",
                "tasks",
                "verify_baseline",
                "build_logic",
                "spring_demos",
                "demos",
                "consumers",
                "tier_e",
                "any",
            ).associateWith { key -> mapOf("value" to "\${{ steps.exec.outputs.$key }}") }

        val validViolations = mutableListOf<String>()
        WorkflowValidator.validateRunCiToolActionOutputs(fakeCiJobs, mapOf("outputs" to validOutputs), validViolations)
        assertEquals(emptyList<String>(), validViolations)

        val droppedAny = validOutputs - "any"
        val missingAnyViolations = mutableListOf<String>()
        WorkflowValidator.validateRunCiToolActionOutputs(fakeCiJobs, mapOf("outputs" to droppedAny), missingAnyViolations)
        assertTrue(missingAnyViolations.any { "steps.exec.outputs.any" in it })
        assertTrue(missingAnyViolations.any { "steps.changes.outputs.any" in it })

        // Scope-aware mismatch: confined scope only emits `run`, referencing `outputs.tasks` fails.
        val scopeMismatchJobs =
            mapOf(
                "confined-helper-kernel" to
                    mapOf(
                        "steps" to
                            listOf(
                                mapOf(
                                    "id" to "targets",
                                    "uses" to "./.github/actions/run-ci-tool",
                                    "with" to mapOf("command" to "route", "scope" to "confined"),
                                ),
                                mapOf("name" to "BadRef", "if" to "steps.targets.outputs.tasks != ''"),
                            ),
                    ),
            )
        val scopeViolations = mutableListOf<String>()
        WorkflowValidator.validateRunCiToolActionOutputs(scopeMismatchJobs, mapOf("outputs" to validOutputs), scopeViolations)
        assertTrue(scopeViolations.any { "outputs.tasks" in it && "confined" in it })

        // Undeclared needs.prepare-ci-tool.outputs.* reference in a downstream job fails.
        val missingPrepareOutJobs =
            mapOf(
                "prepare-ci-tool" to mapOf("outputs" to mapOf("jar_sha256" to "\${{ steps.verify.outputs.jar_sha256 }}")),
                "baseline-kernel" to mapOf("steps" to listOf(mapOf("if" to "needs.prepare-ci-tool.outputs.bogus_flag == 'true'"))),
            )
        val prepareOutViolations = mutableListOf<String>()
        WorkflowValidator.validateRunCiToolActionOutputs(missingPrepareOutJobs, mapOf("outputs" to validOutputs), prepareOutViolations)
        assertTrue(prepareOutViolations.any { "needs.prepare-ci-tool.outputs.bogus_flag" in it })

        val doc = WorkflowValidator.validateRepoPolicy(findRepoRoot())
        assertEquals(emptyList<String>(), doc)
    }

    @Test
    fun `cache restore-save parity rejects key path and cache-hit guard drift`() {
        val validRestore =
            mapOf(
                "id" to "my_cache",
                "uses" to "actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830",
                "with" to mapOf("path" to "/tmp/a\n/tmp/b", "key" to "my-v1-\${{ runner.os }}"),
            )
        val validSave =
            mapOf(
                "if" to "success() && steps.my_cache.outputs.cache-hit != 'true'",
                "uses" to "actions/cache/save@0057852bfaa89a56745cba8c7296529d2fc39830",
                "with" to mapOf("path" to "/tmp/a\n/tmp/b", "key" to "my-v1-\${{ runner.os }}"),
            )
        val okViolations = mutableListOf<String>()
        WorkflowValidator.validateCacheRestoreSavePairs(mapOf("j" to mapOf("steps" to listOf(validRestore, validSave))), okViolations)
        assertEquals(emptyList<String>(), okViolations)

        val mismatchedKeySave = validSave + ("with" to mapOf("path" to "/tmp/a\n/tmp/b", "key" to "my-v1-\${{ runner.arch }}"))
        val keyViolations = mutableListOf<String>()
        WorkflowValidator.validateCacheRestoreSavePairs(mapOf("j" to mapOf("steps" to listOf(validRestore, mismatchedKeySave))), keyViolations)
        assertTrue(keyViolations.any { "restore key" in it })

        val mismatchedPrefixSave = validSave + ("with" to mapOf("path" to "/tmp/a\n/tmp/b", "key" to "other-v1-\${{ runner.os }}"))
        val prefixViolations = mutableListOf<String>()
        WorkflowValidator.validateCacheRestoreSavePairs(mapOf("j" to mapOf("steps" to listOf(validRestore, mismatchedPrefixSave))), prefixViolations)
        assertTrue(prefixViolations.any { "prefix mismatch" in it })

        val mismatchedPathSave = validSave + ("with" to mapOf("path" to "/tmp/a", "key" to "my-v1-\${{ runner.os }}"))
        val pathViolations = mutableListOf<String>()
        WorkflowValidator.validateCacheRestoreSavePairs(mapOf("j" to mapOf("steps" to listOf(validRestore, mismatchedPathSave))), pathViolations)
        assertTrue(pathViolations.any { "restore path" in it })

        val unguardedSave = validSave + ("if" to "success()")
        val guardViolations = mutableListOf<String>()
        WorkflowValidator.validateCacheRestoreSavePairs(mapOf("j" to mapOf("steps" to listOf(validRestore, unguardedSave))), guardViolations)
        assertTrue(guardViolations.any { "cache-hit != 'true'" in it })
    }

    @Test
    fun `security-check actionlint policy requires actionlint-v1 cache restore and curl retry`() {
        val validSteps =
            mapOf(
                "Restore Cached actionlint Binary" to
                    mapOf(
                        "with" to mapOf("key" to "actionlint-v1-\${{ runner.os }}-\${{ runner.arch }}-v1.7.12"),
                    ),
                "Lint Workflows with actionlint" to
                    mapOf(
                        "run" to "curl -fsSL --retry 5 -o actionlint.tar.gz https://example.invalid && actionlint",
                    ),
            )
        val okViolations = mutableListOf<String>()
        WorkflowValidator.validateSecurityCheckActionlint(validSteps, okViolations)
        assertEquals(emptyList<String>(), okViolations)

        val uncachedAndNoRetry =
            mapOf(
                "Lint Workflows with actionlint" to
                    mapOf(
                        "run" to "curl -fsSL -o actionlint.tar.gz https://example.invalid && actionlint",
                    ),
            )
        val badViolations = mutableListOf<String>()
        WorkflowValidator.validateSecurityCheckActionlint(uncachedAndNoRetry, badViolations)
        assertTrue(badViolations.any { "curl --retry" in it })
        assertTrue(badViolations.any { "actionlint-v1-*" in it })
    }

    @Test
    fun `ci-perf-report workflow policy rejects write permissions and unvalidated input interpolation`(
        @TempDir tempDir: Path,
    ) {
        Files.createDirectories(tempDir.resolve(".github/workflows"))
        Files.writeString(
            tempDir.resolve(".github/workflows/ci-perf-report.yml"),
            """
            name: Bad Report
            on:
              workflow_dispatch: {}
            permissions:
              actions: write
            jobs:
              perf-report:
                runs-on: ubuntu-26.04
                permissions:
                  actions: write
                  contents: read
                steps:
                  - run: echo ${'$'}{{ inputs.runs }}
            """.trimIndent(),
        )
        val violations = mutableListOf<String>()
        WorkflowValidator.validatePerfReportWorkflow(tempDir, violations)
        assertTrue(violations.any { "schedule" in it })
        assertTrue(violations.any { "top-level permissions" in it })
        assertTrue(violations.any { "strictly actions: read and contents: read" in it })
        assertTrue(violations.any { "inputs.*" in it })
    }

    @Test
    fun `nightly-mutation policy rejects missing pitest task, writable cache, pull_request trigger, and wrong report-status permissions`(
        @TempDir tempDir: Path,
    ) {
        Files.createDirectories(tempDir.resolve(".github/workflows"))
        Files.writeString(
            tempDir.resolve(".github/workflows/nightly-mutation.yml"),
            """
            name: Bad Nightly Mutation
            on:
              pull_request: {}
            permissions:
              contents: write
            jobs:
              mutation-tests:
                runs-on: ubuntu-26.04
                steps:
                  - name: Select Mutation Shard
                    run: echo ${'$'}{{ inputs.shard }} :platform:pitest
                  - name: Setup JDK 25 & Gradle
                    uses: ./.github/actions/setup-jdk-gradle
                    with:
                      cache-read-only: "false"
              report-status:
                needs: [core-quality]
                runs-on: ubuntu-26.04
                permissions:
                  contents: write
                steps:
                  - run: echo hi
            """.trimIndent(),
        )
        val violations = mutableListOf<String>()
        WorkflowValidator.validateNightlyMutationWorkflow(tempDir, violations)
        assertTrue(violations.any { "top-level permissions" in it })
        assertTrue(violations.any { "schedule trigger" in it })
        assertTrue(violations.any { "must not trigger on pull_request" in it })
        assertTrue(violations.any { "cache-read-only: true" in it })
        assertTrue(violations.any { "missing PIT task :enforcer:pitest" in it })
        assertTrue(violations.any { "inputs.*" in it })
        assertTrue(violations.any { "needs: [mutation-tests]" in it })
        assertTrue(violations.any { "issues: write without contents permissions" in it })
    }

    @Test
    fun `security-scanners and nightly-ecosystem policies enforce schedule-only triggers and least privilege`(
        @TempDir tempDir: Path,
    ) {
        Files.createDirectories(tempDir.resolve(".github/workflows"))
        Files.writeString(
            tempDir.resolve(".github/workflows/security-scanners.yml"),
            """
            name: Bad Security Scanners
            on:
              pull_request: {}
            permissions:
              contents: write
            jobs:
              codeql:
                runs-on: ubuntu-26.04
                permissions:
                  contents: read
                steps:
                  - name: Setup JDK 25 & Gradle
                    uses: ./.github/actions/setup-jdk-gradle
                    with:
                      cache-read-only: "false"
            """.trimIndent(),
        )
        val secViolations = mutableListOf<String>()
        WorkflowValidator.validateSecurityScannersWorkflow(tempDir, secViolations)
        assertTrue(secViolations.any { "top-level permissions" in it })
        assertTrue(secViolations.any { "schedule trigger" in it })
        assertTrue(secViolations.any { "must not trigger on pull_request" in it })
        assertTrue(secViolations.any { "security-events: write" in it })
        assertTrue(secViolations.any { "cache-read-only: true" in it })

        Files.writeString(
            tempDir.resolve(".github/workflows/nightly-ecosystem.yml"),
            """
            name: Bad Nightly Ecosystem
            on:
              pull_request: {}
            permissions:
              contents: write
            jobs:
              ecosystem-checks:
                runs-on: ubuntu-26.04
                steps:
                  - name: Setup JDK 25 & Gradle
                    uses: ./.github/actions/setup-jdk-gradle
                    with:
                      cache-read-only: "false"
                  - name: Run Demo Checks
                    run: echo ${'$'}{{ inputs.target }}
                  - name: Verify Packaged Consumers on JDK 25
                    run: echo nope
              report-status:
                needs: [other]
                runs-on: ubuntu-26.04
                permissions:
                  contents: write
                steps:
                  - run: echo hi
            """.trimIndent(),
        )
        val ecoViolations = mutableListOf<String>()
        WorkflowValidator.validateNightlyEcosystemWorkflow(tempDir, ecoViolations)
        assertTrue(ecoViolations.any { "top-level permissions" in it })
        assertTrue(ecoViolations.any { "schedule trigger" in it })
        assertTrue(ecoViolations.any { "must not trigger on pull_request" in it })
        assertTrue(ecoViolations.any { "cache-read-only: true" in it })
        assertTrue(ecoViolations.any { "missing task :demos:cli-demo:check" in it })
        assertTrue(ecoViolations.any { "consumerCheck" in it })
        assertTrue(ecoViolations.any { "inputs.*" in it })
        assertTrue(ecoViolations.any { "needs: [ecosystem-checks]" in it })
        assertTrue(ecoViolations.any { "issues: write without contents permissions" in it })
    }

    @Test
    fun `security-scanners policy enforces CodeQL JVM module parity against settings gradle`(
        @TempDir tempDir: Path,
    ) {
        Files.createDirectories(tempDir.resolve(".github/workflows"))
        Files.createDirectories(tempDir.resolve("mod-a/src/main/kotlin"))
        Files.createDirectories(tempDir.resolve("mod-b/src/main/java"))
        Files.createDirectories(tempDir.resolve("demos/sample/src/main/kotlin"))
        Files.writeString(
            tempDir.resolve("settings.gradle.kts"),
            """
            include(":mod-a")
            include(":mod-b")
            include(":demos:sample")
            """.trimIndent(),
        )
        Files.writeString(
            tempDir.resolve(".github/workflows/security-scanners.yml"),
            """
            name: Security Scanners
            on:
              schedule:
                - cron: '0 5 * * *'
            permissions: {}
            jobs:
              codeql:
                runs-on: ubuntu-26.04
                permissions:
                  contents: read
                  security-events: write
                steps:
                  - name: Setup JDK 25 & Gradle
                    uses: ./.github/actions/setup-jdk-gradle
                    with:
                      cache-read-only: "true"
                  - name: Build JVM Modules for CodeQL
                    run: ./gradlew :mod-a:classes --no-daemon
            """.trimIndent(),
        )
        val violations = mutableListOf<String>()
        WorkflowValidator.validateSecurityScannersWorkflow(tempDir, violations)
        assertTrue(violations.any { "missing :mod-b:classes" in it }, "Expected missing :mod-b, got: $violations")
        assertTrue(violations.none { ":mod-a" in it || ":demos:sample" in it }, "Unexpected violation: $violations")
    }

    @Test
    fun `nightly-fuzz policy enforces target parity, read-only cache, schedule-only trigger, and least privilege`(
        @TempDir tempDir: Path,
    ) {
        Files.createDirectories(tempDir.resolve(".github/workflows"))
        val fuzzDir = tempDir.resolve("enforcer/src/test/kotlin/dev/mazewall/fuzz")
        Files.createDirectories(fuzzDir)
        Files.writeString(
            fuzzDir.resolve("SampleFuzzTest.kt"),
            """
            package dev.mazewall.fuzz

            class SampleFuzzTest {
                @FuzzTest(maxDuration = "5s")
                fun fuzzAlpha(data: ByteArray) {}

                @FuzzTest
                fun fuzzBeta(data: ByteArray) {}
            }
            """.trimIndent(),
        )
        Files.writeString(
            tempDir.resolve(".github/workflows/nightly-fuzz.yml"),
            """
            name: Bad Nightly Fuzz
            on:
              pull_request: {}
            permissions:
              contents: write
            jobs:
              fuzz:
                runs-on: ubuntu-26.04
                strategy:
                  matrix:
                    include:
                      - module: ':enforcer'
                        short_name: 'dup'
                        target: 'dev.mazewall.fuzz.SampleFuzzTest.fuzzAlpha'
                        artifact_dir: 'wrong'
                      - module: ':enforcer'
                        short_name: 'dup'
                        target: 'dev.mazewall.fuzz.SampleFuzzTest.fuzzStale'
                        artifact_dir: 'enforcer'
                steps:
                  - name: Setup JDK 25 & Gradle
                    uses: ./.github/actions/setup-jdk-gradle
                    with:
                      cache-read-only: "false"
                  - name: Run Jazzer Target
                    run: echo ${'$'}{{ inputs.max_duration }}
              report-status:
                needs: [other]
                runs-on: ubuntu-26.04
                permissions:
                  contents: write
                steps:
                  - run: echo hi
            """.trimIndent(),
        )
        val violations = mutableListOf<String>()
        WorkflowValidator.validateNightlyFuzzWorkflow(tempDir, violations)
        assertTrue(violations.any { "top-level permissions" in it })
        assertTrue(violations.any { "schedule trigger" in it })
        assertTrue(violations.any { "must not trigger on pull_request or push" in it })
        assertTrue(violations.any { "cache-read-only: true" in it })
        assertTrue(violations.any { "inputs.*" in it })
        assertTrue(violations.any { "duplicate or blank short_name 'dup'" in it })
        assertTrue(violations.any { "artifact_dir 'wrong' must equal 'enforcer'" in it })
        assertTrue(violations.any { "missing @FuzzTest target :enforcer:dev.mazewall.fuzz.SampleFuzzTest.fuzzBeta" in it })
        assertTrue(violations.any { "stale matrix target :enforcer:dev.mazewall.fuzz.SampleFuzzTest.fuzzStale" in it })
        assertTrue(violations.any { "needs: [fuzz]" in it })
        assertTrue(violations.any { "issues: write without contents permissions" in it })
    }

    @Test
    fun `native Go cache trim guard requires trim txt refresh on all Go gate steps`() {
        val stepNames =
            listOf(
                "Run JVM Enricher Go and eBPF Unit, Vulnerability, and Build Gates",
            )
        val validSteps =
            stepNames.associateWith {
                mapOf<String, Any?>("run" to "mkdir -p \"\$GOCACHE\"\nprintf '%s\\n' \"\$(date +%s)\" > \"\$GOCACHE/trim.txt\"")
            }
        val validViolations = mutableListOf<String>()
        WorkflowValidator.validateNativeGoCacheTrimGuard(validSteps, validViolations)
        assertEquals(emptyList<String>(), validViolations)

        val missingTrimSteps = validSteps.toMutableMap()
        missingTrimSteps[stepNames[0]] = mapOf("run" to "mkdir -p \"\$GOCACHE\"")
        val missingViolations = mutableListOf<String>()
        WorkflowValidator.validateNativeGoCacheTrimGuard(missingTrimSteps, missingViolations)
        assertEquals(1, missingViolations.size)
        assertTrue(missingViolations.single().contains("\$GOCACHE/trim.txt"))
        assertTrue(missingViolations.single().contains(stepNames[0]))
    }

    @Test
    fun `sbob-xray composite action enforces PR-first inputs, outputs, SHA pins, cache guards, and safe run blocks`() {
        val actionPath = repoRoot.resolve(".github/actions/sbob-xray/action.yml")
        val rawAction = Files.readString(actionPath, Charsets.UTF_8)
        assertFalse(rawAction.contains("\${{ secrets."), "action.yml must never reference secrets.*")
        assertTrue(
            rawAction.contains("# zizmor: ignore[cache-poisoning] -- SHA-256 verified post-restore before extraction"),
            "Expected zizmor cache-poisoning ignore comment above cache steps",
        )
        val (validatedCount, yamlViolations) = WorkflowValidator.validateWorkflowFiles(repoRoot, listOf(actionPath))
        assertEquals(1, validatedCount)
        assertEquals(emptyList<String>(), yamlViolations)

        val doc = WorkflowValidator.loadSingleYamlMapping(actionPath, ".github/actions/sbob-xray/action.yml").getOrThrow()
        val inputs = doc["inputs"] as Map<*, *>
        val expectedInputs =
            setOf(
                "mode",
                "cli-jar",
                "cli-jar-sha256",
                "sbob-version",
                "sbob-sha256",
                "release-repo",
                "cache-cli",
                "target-jar",
                "target-dir",
                "image",
                "gav",
                "compare-targets",
                "baseline",
                "base-target-jar",
                "base-target-dir",
                "base-image",
                "policy",
                "extra-sinks",
                "entry-class",
                "app-packages",
                "fail-on-escalation",
                "allow-partial",
                "sarif-out",
                "upload-sarif",
                "sarif-category",
                "html-out",
                "write-summary",
                "summary-out",
                "comment-on-pr",
                "github-token",
                "upload-baseline-artifact",
            )
        assertEquals(expectedInputs, inputs.keys)
        assertEquals(false, (inputs["cli-jar"] as Map<*, *>)["required"])
        assertEquals("0.1.0-alpha.1", (inputs["sbob-version"] as Map<*, *>)["default"])
        assertEquals("Pilleo/mazewall", (inputs["release-repo"] as Map<*, *>)["default"])
        assertEquals("true", (inputs["cache-cli"] as Map<*, *>)["default"])
        assertEquals("\${{ github.token }}", (inputs["github-token"] as Map<*, *>)["default"])

        val outputs = doc["outputs"] as Map<*, *>
        assertEquals(setOf("exit-code", "sarif-file", "html-file", "summary-file"), outputs.keys)
        for (key in outputs.keys) {
            assertEquals("\${{ steps.run-xray.outputs.$key }}", (outputs[key] as Map<*, *>)["value"])
        }

        val runs = doc["runs"] as Map<*, *>
        assertEquals("composite", runs["using"])
        val steps = (runs["steps"] as List<*>).map { it as Map<*, *> }

        for (step in steps) {
            val stepName = step["name"] as String
            val uses = step["uses"] as? String
            if (uses != null) {
                assertTrue(WorkflowValidator.isPinnedUses(uses), "Unpinned uses in step '$stepName': $uses")
            }
            val script = step["run"] as? String
            if (script != null) {
                assertEquals("bash", step["shell"], "Expected shell: bash in step '$stepName'")
                assertTrue(script.contains("set -euo pipefail"), "Expected set -euo pipefail in step '$stepName'")
                assertFalse(script.contains("\${{ inputs."), "Forbidden inputs.* interpolation in step '$stepName'")
                assertFalse(script.contains("\${{ secrets."), "Forbidden secrets.* interpolation in step '$stepName'")
                assertFalse(script.contains("\${{"), "Forbidden expression interpolation in run block of step '$stepName'")
            }
        }

        val prepareStep = steps.single { it["id"] == "prepare-cli" }
        val prepareEnv = prepareStep["env"] as Map<*, *>
        for (k in listOf("sbob-version", "sbob-sha256", "release-repo", "cache-cli")) {
            assertTrue(prepareEnv.values.contains("\${{ inputs.$k }}"), "Missing prepare-cli env mapping for inputs.$k")
        }
        val prepareScript = prepareStep["run"] as String
        assertTrue(prepareScript.contains("Refusing unverified auto-download"))
        assertTrue(prepareScript.contains("owner and repo must not be '.' or '..'"))
        assertTrue(prepareScript.contains("repo_hash"))
        assertTrue(prepareScript.contains("\${expected_sha256}"))
        assertFalse(prepareScript.contains("\${expected_sha256:0:16}"))

        val restoreCache = steps.single { it["id"] == "restore-cli-cache" }
        val saveCache = steps.single { it["name"] == "Save SBoB CLI Archive Cache" }
        assertEquals(
            "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            restoreCache["uses"],
        )
        assertEquals(
            "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            saveCache["uses"],
        )
        assertEquals(
            (restoreCache["with"] as Map<*, *>)["path"],
            (saveCache["with"] as Map<*, *>)["path"],
        )
        assertEquals(
            (restoreCache["with"] as Map<*, *>)["key"],
            (saveCache["with"] as Map<*, *>)["key"],
        )
        val saveIf = saveCache["if"] as String
        assertTrue(saveIf.contains("success()"))
        assertTrue(saveIf.contains("steps.restore-cli-cache.outputs.cache-hit != 'true'"))
        assertTrue(saveIf.contains("github.event_name == 'push'"))
        assertTrue(saveIf.contains("github.ref_type == 'branch'"))
        assertTrue(saveIf.contains("github.ref_name == github.event.repository.default_branch"))

        val runStep = steps.single { it["id"] == "run-xray" }
        val runScript = runStep["run"] as String
        val env = runStep["env"] as Map<*, *>
        for (inputKey in expectedInputs) {
            assertTrue(env.values.contains("\${{ inputs.$inputKey }}"), "Missing env mapping for inputs.$inputKey")
        }
        assertTrue(env.values.contains("\${{ github.event.pull_request.base.sha }}"))
        assertTrue(env.values.contains("\${{ github.event.pull_request.base.ref }}"))
        assertTrue(env.values.contains("\${{ github.repository }}"))
        assertTrue(env.values.contains("\${{ github.event_name }}"))
        assertTrue(env.values.contains("\${{ github.ref_name }}"))
        assertTrue(env.values.contains("\${{ github.event.repository.default_branch }}"))

        assertTrue(runScript.contains("sha256sum -c -"))
        assertTrue(runScript.contains("shasum -a 256 -c -"))
        assertTrue(runScript.contains("cygpath -u"))
        assertTrue(runScript.contains("--proto-redir '=https'"))
        assertTrue(runScript.contains("--paginate --slurp"))
        assertTrue(runScript.contains("head_repository_id"))
        assertTrue(runScript.contains("repository_id"))
        assertTrue(runScript.contains("head -c \"\$(( max_json_bytes + 1 ))\""))
        assertTrue(runScript.contains("is_complete_baseline_json"))
        assertTrue(runScript.contains("PARTIAL_UNVERIFIED"))
        assertTrue(runScript.contains("LC_ALL=C awk"))
        assertTrue(runScript.contains("--enable-native-access=ALL-UNNAMED"))
        assertTrue(runScript.contains("! -L \"\$GITHUB_OUTPUT\""))
        assertTrue(runScript.contains("! -L \"\$GITHUB_STEP_SUMMARY\""))
        assertTrue(runScript.contains("max_bytes=921600"))
        assertTrue(runScript.contains("append_bounded_summary"))
        assertTrue(runScript.contains("policy input is only supported when mode is 'diff' or 'auto-diff'"))
        assertTrue(runScript.contains("upload-sarif is not supported when mode is 'compare'"))
        assertTrue(runScript.contains("Auto-Diff Bootstrap"))
        assertTrue(runScript.contains("sbob-xray-baseline-"))
        assertTrue(runScript.contains("xray-compare"))
        assertTrue(runScript.contains("--image"))
        assertTrue(runScript.contains("--gav"))
        assertTrue(runScript.contains("--html-out"))

        val uploadBaselineStep = steps.single { it["name"] == "Upload Baseline Artifact" }
        assertEquals(
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            uploadBaselineStep["uses"],
        )
        val uploadBaselineIf = uploadBaselineStep["if"] as String
        assertTrue(uploadBaselineIf.contains("!cancelled()"))
        assertTrue(uploadBaselineIf.contains("inputs.mode == 'auto-diff'"))
        assertTrue(uploadBaselineIf.contains("inputs.upload-baseline-artifact == 'true'"))
        assertTrue(uploadBaselineIf.contains("steps.run-xray.outputs.has-baseline-artifact == 'true'"))

        val uploadStep = steps.single { it["name"] == "Upload SARIF to GitHub Code Scanning" }
        assertEquals(
            "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
            uploadStep["uses"],
        )
        val uploadIf = uploadStep["if"] as String
        assertTrue(uploadIf.contains("!cancelled()"))
        assertTrue(uploadIf.contains("inputs.upload-sarif == 'true'"))
        assertTrue(uploadIf.contains("inputs.mode != 'compare'"))
        assertTrue(uploadIf.contains("steps.run-xray.outputs.has-sarif == 'true'"))

        val commentStep = steps.single { it["name"] == "Post Sticky PR Comment" }
        val commentIf = commentStep["if"] as String
        assertTrue(commentIf.contains("!cancelled()"))
        assertTrue(commentIf.contains("inputs.comment-on-pr == 'true'"))
        assertTrue(commentIf.contains("github.event_name == 'pull_request'"))
        assertTrue(commentIf.contains("steps.run-xray.outputs.summary-file != ''"))
        val commentEnv = commentStep["env"] as Map<*, *>
        assertEquals(setOf("GH_TOKEN", "GH_REPO", "PR_NUMBER", "SUMMARY_FILE", "SARIF_CATEGORY"), commentEnv.keys)
        val commentScript = commentStep["run"] as String
        assertTrue(commentScript.contains("<!-- sbob-xray-report -->"))
        assertTrue(commentScript.contains("<!-- sbob-xray-category:"))
        assertTrue(commentScript.contains("max_body_bytes=60000"))
        assertTrue(commentScript.contains("jq -Rs '{body: .}'"))
        assertTrue(commentScript.contains("user.get(\"type\") == \"Bot\""))
        assertTrue(commentScript.contains("(.user.type // \"\") == \"Bot\""))
        assertTrue(commentScript.contains("body.startswith(prefix)"))
        assertTrue(commentScript.contains("startswith(\$m1 + \"\\n\" + \$m2 + \"\\n\")"))
        assertTrue(commentScript.contains("LC_ALL=C awk"))
        assertTrue(commentScript.contains("HTTP 403"))
        assertTrue(commentScript.contains("HTTP 404"))
        assertTrue(commentScript.contains("::warning::"))

        // Every mktemp template must end with trailing XXXXXX for BSD/macOS compatibility.
        val mktempTemplates = Regex("""mktemp(?:\s+-d)?\s+"([^"]+)"""").findAll(rawAction).map { it.groupValues[1] }.toList()
        assertTrue(mktempTemplates.isNotEmpty(), "Expected mktemp templates in action.yml")
        for (tmpl in mktempTemplates) {
            assertTrue(tmpl.endsWith("XXXXXX"), "mktemp template must end with XXXXXX: $tmpl")
        }

        val policyDesc = (inputs["policy"] as Map<*, *>)["description"] as String
        val uploadSarifDesc = (inputs["upload-sarif"] as Map<*, *>)["description"] as String
        assertTrue(policyDesc.contains("diff and auto-diff modes only"), policyDesc)
        assertTrue(uploadSarifDesc.contains("rejected in compare"), uploadSarifDesc)
    }

    @Test
    fun `ci workflow dogfoods sbob-xray composite action with read-only permissions and env-mapped outputs`() {
        val ciPath = repoRoot.resolve(".github/workflows/ci.yml")
        val ciDoc = WorkflowValidator.loadSingleYamlMapping(ciPath, ".github/workflows/ci.yml").getOrThrow()
        val jobs = ciDoc["jobs"] as Map<*, *>
        val integrations = jobs["integrations-and-consumers"] as Map<*, *>
        val perms = integrations["permissions"] as Map<*, *>
        assertEquals(setOf("contents", "actions"), perms.keys)
        assertEquals("read", perms["contents"])
        assertEquals("read", perms["actions"])
        assertFalse(perms.values.any { it == "write" }, "integrations-and-consumers must stay read-only")

        val steps = integrations["steps"] as List<*>
        val stepMaps = steps.map { it as Map<*, *> }
        val prep = stepMaps.single { it["name"] == "Prepare SBoB X-Ray Dogfood Inputs" }
        val scan = stepMaps.single { it["name"] == "Dogfood SBoB X-Ray Action (scan)" }
        val autodiff = stepMaps.single { it["name"] == "Dogfood SBoB X-Ray Action (auto-diff)" }
        val verify = stepMaps.single { it["name"] == "Verify SBoB X-Ray Dogfood Outputs" }

        listOf(prep, scan, autodiff, verify).forEach { step ->
            assertEquals("needs.prepare-ci-tool.outputs.integrations_spring_demos == 'true'", step["if"])
        }
        assertEquals("./.github/actions/sbob-xray", scan["uses"])
        assertEquals("./.github/actions/sbob-xray", autodiff["uses"])
        val scanWith = scan["with"] as Map<*, *>
        val autodiffWith = autodiff["with"] as Map<*, *>
        assertEquals("scan", scanWith["mode"])
        assertEquals("auto-diff", autodiffWith["mode"])
        assertEquals("\${{ steps.sbob-dogfood-prep.outputs.cli_jar_sha256 }}", scanWith["cli-jar-sha256"])
        assertEquals("\${{ steps.sbob-dogfood-prep.outputs.cli_jar_sha256 }}", autodiffWith["cli-jar-sha256"])
        assertEquals("false", scanWith["upload-sarif"])
        assertEquals("false", autodiffWith["upload-sarif"])
        assertEquals("false", scanWith["allow-partial"])
        assertEquals("false", autodiffWith["allow-partial"])
        assertEquals("true", autodiffWith["upload-baseline-artifact"])
        assertTrue(scanWith["upload-baseline-artifact"] in setOf(null, "false"))
        assertTrue(scanWith["comment-on-pr"] in setOf(null, "false"))
        assertTrue(autodiffWith["comment-on-pr"] in setOf(null, "false"))
        val prepRun = prep["run"] as String
        assertTrue(prepRun.contains("sha256sum"))
        assertFalse(prepRun.contains("\${{"), "Prep step run block must not interpolate expressions directly")
        val verifyRun = verify["run"] as String
        assertFalse(verifyRun.contains("\${{"), "Verify step run block must not interpolate expressions directly")
        val verifyEnv = verify["env"] as Map<*, *>
        assertEquals(
            mapOf(
                "SCAN_EXIT" to "\${{ steps.sbob-dogfood-scan.outputs.exit-code }}",
                "SCAN_SARIF" to "\${{ steps.sbob-dogfood-scan.outputs.sarif-file }}",
                "SCAN_HTML" to "\${{ steps.sbob-dogfood-scan.outputs.html-file }}",
                "SCAN_SUMMARY" to "\${{ steps.sbob-dogfood-scan.outputs.summary-file }}",
                "DIFF_EXIT" to "\${{ steps.sbob-dogfood-autodiff.outputs.exit-code }}",
                "DIFF_SARIF" to "\${{ steps.sbob-dogfood-autodiff.outputs.sarif-file }}",
                "DIFF_HTML" to "\${{ steps.sbob-dogfood-autodiff.outputs.html-file }}",
                "DIFF_SUMMARY" to "\${{ steps.sbob-dogfood-autodiff.outputs.summary-file }}",
            ),
            verifyEnv,
        )
    }

    private fun findRepoRoot(): Path {
        var current = Path.of(".").toAbsolutePath().normalize()
        while (!Files.exists(current.resolve(".git"))) {
            current = current.parent ?: error("Unable to locate repo root")
        }
        return current
    }
}
