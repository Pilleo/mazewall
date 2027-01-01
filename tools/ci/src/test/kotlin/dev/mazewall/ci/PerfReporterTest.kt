package dev.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

class PerfReporterTest {
    private val now: Instant = Instant.parse("2026-12-18T10:00:00Z")

    @Test
    fun `separates active runs from fast-skipped lanes and computes cache plus local scorecard`() {
        val runs =
            listOf(
                WorkflowRunSummary(1L, "pull_request", "completed", "success", 1, now.minusSeconds(3600), now.minusSeconds(3000), "PR fast-skip"),
                WorkflowRunSummary(2L, "pull_request", "completed", "success", 1, now.minusSeconds(2400), now.minusSeconds(1800), "PR active"),
                WorkflowRunSummary(3L, "push", "completed", "failure", 1, now.minusSeconds(1200), now.minusSeconds(600), "Master fail"),
            )
        val jobsByRun =
            mapOf(
                1L to
                    listOf(
                        WorkflowJobSummary(
                            id = 10L,
                            name = "Baseline Privileged Kernel",
                            conclusion = "success",
                            startedAt = now.minusSeconds(3600),
                            completedAt = now.minusSeconds(3590),
                            steps = listOf(JobStepSummary("Run Privileged Kernel Gate", "skipped")),
                        ),
                        WorkflowJobSummary(
                            id = 11L,
                            name = "Core Host Quality",
                            conclusion = "success",
                            startedAt = now.minusSeconds(3600),
                            completedAt = now.minusSeconds(3500),
                            steps = listOf(JobStepSummary("Run Host Unit and Reproducibility Gates", "success")),
                        ),
                    ),
                2L to
                    listOf(
                        WorkflowJobSummary(
                            id = 20L,
                            name = "Baseline Privileged Kernel",
                            conclusion = "success",
                            startedAt = now.minusSeconds(2400),
                            completedAt = now.minusSeconds(2040),
                            steps = listOf(JobStepSummary("Run Privileged Kernel Gate", "success")),
                        ),
                        WorkflowJobSummary(
                            id = 21L,
                            name = "Core Host Quality",
                            conclusion = "success",
                            startedAt = now.minusSeconds(2400),
                            completedAt = now.minusSeconds(2160),
                            steps = listOf(JobStepSummary("Run Host Unit and Reproducibility Gates", "success")),
                        ),
                    ),
                3L to
                    listOf(
                        WorkflowJobSummary(
                            id = 30L,
                            name = "Baseline Privileged Kernel",
                            conclusion = "failure",
                            startedAt = now.minusSeconds(1200),
                            completedAt = now.minusSeconds(800),
                            steps = listOf(JobStepSummary("Run Privileged Kernel Gate", "failure")),
                        ),
                        WorkflowJobSummary(31L, "Publish Verified Packages", "skipped", null, null, emptyList()),
                        WorkflowJobSummary(32L, "Mutation Validation (\${{ matrix.shard }})", "success", now.minusSeconds(1200), now.minusSeconds(1000), emptyList()),
                        WorkflowJobSummary(
                            id = 33L,
                            name = "Mutation Validation (core)",
                            conclusion = "success",
                            startedAt = now.minusSeconds(1200),
                            completedAt = now.minusSeconds(500),
                            steps = listOf(JobStepSummary("Run PIT Mutation Coverage", "success")),
                        ),
                        WorkflowJobSummary(
                            id = 34L,
                            name = "Mutation Validation (sbob)",
                            conclusion = "success",
                            startedAt = now.minusSeconds(1200),
                            completedAt = now.minusSeconds(900),
                            steps = listOf(JobStepSummary("Run PIT Mutation Coverage", "success")),
                        ),
                        WorkflowJobSummary(
                            id = 35L,
                            name = "Confined Helper Kernel",
                            conclusion = "success",
                            startedAt = now.minusSeconds(1200),
                            completedAt = now.minusSeconds(850),
                            steps = listOf(JobStepSummary("Run Fresh Confined Helper Kernel Tests", "success")),
                        ),
                    ),
            )
        val caches =
            listOf(
                ActionsCacheEntry(100L, "podman-runner-v3-${"a".repeat(64)}", "refs/heads/master", 9_000_000_000L, now.minusSeconds(7200), now.minusSeconds(7200)),
                ActionsCacheEntry(101L, "podman-runner-v3-${"b".repeat(64)}", "refs/heads/master", 1_000_000_000L, now.minusSeconds(36000), now.minusSeconds(36000)),
            )

        val tsv =
            """
            timestamp_utc	branch	outcome	failed_stage	staged_files	total_s	lock_wait_s	audit_s	gradle_s	confined_mode	confined_s	build_logic_s	tools_ci_s
            2026-12-18T08:00:00Z	feat/a	pass	none	3	90	0	1	88	skipped_uptodate	0	0	0
            2026-12-18T08:30:00Z	feat/a	fail	gradle	2	15	0	1	14	none	0	0	0
            2026-12-18T09:00:00Z	feat/a	pass	none	5	150	0	1	148	ran	30	0	0
            """.trimIndent()
        val preCommit = PerfReporter.parsePreCommitHistory(tsv)
        assertNotNull(preCommit)
        assertEquals(3, preCommit!!.totalRows)
        assertEquals(2, preCommit.passCount)
        assertEquals(1, preCommit.failCount)
        assertEquals(90L, preCommit.recentPassP50Seconds)

        val report =
            PerfReporter.analyze(
                repo = "Pilleo/mazewall",
                runs = runs,
                jobsByRunId = jobsByRun,
                caches = caches,
                defaultBranch = "master",
                preCommitStats = preCommit,
                localDiskStats =
                    LocalDiskStats(
                        gradleCachesTotalBytes = 1_800_000_000L,
                        gradleBuildCacheBytes = 1_000_000_000L,
                        gradleModulesBytes = 500_000_000L,
                        gradleTestKitBytes = 200_000_000L,
                        containerGradleBytes = 200_000_000L,
                        containerTestKitBytes = 50_000_000L,
                    ),
                now = now,
            )

        assertEquals(MetricStatus.FAIL, report.overallStatus)
        val prBaseline = report.laneStats.single { it.event == "pull_request" && it.jobName == "Baseline Privileged Kernel" }
        assertEquals(1, prBaseline.activeCount)
        assertEquals(1, prBaseline.fastSkippedCount)
        assertEquals(360L, prBaseline.activeP50Seconds) // 10s fast-skip excluded from active durations
        assertTrue(report.laneStats.none { "\${{" in it.jobName })
        assertTrue(report.checks.any { it.name == "Active p90: Confined Helper Kernel" && it.status == MetricStatus.PASS })

        assertTrue(
            PerfReporter.isJobActive(
                WorkflowJobSummary(
                    id = 40L,
                    name = "Native C++ & HotSpot Agentless Go",
                    conclusion = "success",
                    startedAt = now.minusSeconds(300),
                    completedAt = now.minusSeconds(120),
                    steps = listOf(
                        JobStepSummary("Run Native Stack Agent CMake and CTest", "skipped"),
                        JobStepSummary("Run HotSpot Agentless Go Unit and Vulnerability Gates", "skipped"),
                        JobStepSummary("Run JVM Enricher Go and eBPF Unit, Vulnerability, and Build Gates", "skipped"),
                        JobStepSummary("Run IG Enricher Go Unit, Vulnerability, and Build Gates", "success"),
                    ),
                ),
            ),
        )
        assertTrue(
            PerfReporter.isJobActive(
                WorkflowJobSummary(
                    id = 41L,
                    name = "JVMTI-eBPF Host Quality",
                    conclusion = "success",
                    startedAt = now.minusSeconds(300),
                    completedAt = now.minusSeconds(120),
                    steps = listOf(JobStepSummary("Run JVMTI-eBPF Host Quality Checks", "success")),
                ),
            ),
        )
        assertFalse(
            PerfReporter.isJobActive(
                WorkflowJobSummary(
                    id = 42L,
                    name = "JVMTI-eBPF Host Quality",
                    conclusion = "success",
                    startedAt = now.minusSeconds(300),
                    completedAt = now.minusSeconds(295),
                    steps = listOf(JobStepSummary("Run JVMTI-eBPF Host Quality Checks", "skipped")),
                ),
            ),
        )

        assertTrue(
            PerfReporter.isJobActive(
                WorkflowJobSummary(
                    id = 43L,
                    name = "Integrations, Demos & Packaged Consumers",
                    conclusion = "success",
                    startedAt = now.minusSeconds(300),
                    completedAt = now.minusSeconds(120),
                    steps = listOf(
                        JobStepSummary("Run Plugin and Spring Integration Checks", "skipped"),
                        JobStepSummary("Run JVMTI-eBPF Host Quality Checks", "success"),
                    ),
                ),
            ),
        )
        assertTrue(
            PerfReporter.isPrInfraOrFlakeRun(
                WorkflowRunSummary(50L, "pull_request", "completed", "success", 2, now.minusSeconds(600), now.minusSeconds(300), "Flake rerun"),
                emptyList(),
            ),
        )
        assertFalse(
            PerfReporter.isPrInfraOrFlakeRun(
                WorkflowRunSummary(51L, "pull_request", "completed", "failure", 1, now.minusSeconds(600), now.minusSeconds(300), "Dev unit test failure"),
                listOf(
                    WorkflowJobSummary(
                        id = 510L,
                        name = "Core Host Quality",
                        conclusion = "failure",
                        startedAt = now.minusSeconds(600),
                        completedAt = now.minusSeconds(300),
                        steps = listOf(JobStepSummary("Run Host Unit and Reproducibility Gates", "failure")),
                    ),
                ),
            ),
        )
        assertTrue(
            PerfReporter.isPrInfraOrFlakeRun(
                WorkflowRunSummary(52L, "pull_request", "completed", "failure", 1, now.minusSeconds(600), now.minusSeconds(300), "Setup crash"),
                listOf(
                    WorkflowJobSummary(
                        id = 520L,
                        name = "Core Host Quality",
                        conclusion = "failure",
                        startedAt = now.minusSeconds(600),
                        completedAt = now.minusSeconds(580),
                        steps = listOf(JobStepSummary("Setup JDK 25 & Gradle", "failure")),
                    ),
                ),
            ),
        )

        val md = PerfReporter.renderMarkdown(report)
        assertTrue("Actions Cache Total" in md)
        assertTrue("CI Active vs Fast-Skipped Lanes" in md)
        assertTrue("GitHub Actions Cache Breakdown" in md)
        assertTrue("max=2m30s" in md)
        assertTrue("test-kit=" in md)
        assertTrue("container-test-kit=" in md)
    }

    @Test
    fun `execute honors idle fast-skip, rate-limit guard, and fail-on exit code`(
        @TempDir tempDir: Path,
    ) {
        var rateRemaining = 900
        var runUpdatedAgoSeconds = 72_000L // 20h ago -> idle over 6h window
        var jobsFetched = 0

        val fakeClient =
            object : GitHubApiClient {
                override fun resolveDefaultRepo() = Result.success("Pilleo/mazewall")

                override fun listCaches(repo: String) =
                    Result.success(
                        listOf(
                            ActionsCacheEntry(1L, "podman-runner-v3-${"a".repeat(64)}", "refs/heads/master", 500_000_000L, now.minusSeconds(3600), now.minusSeconds(3600)),
                        ),
                    )

                override fun deleteCache(
                    repo: String,
                    id: Long,
                ) = DeleteCacheResult.Deleted

                override fun countActiveRuns(
                    repo: String,
                    branch: String,
                    excludeRunId: Long?,
                ) = Result.success(0)

                override fun listWorkflowRuns(
                    repo: String,
                    workflowFile: String,
                    limit: Int,
                ) = Result.success(
                    listOf(
                        WorkflowRunSummary(10L, "push", "completed", "failure", 1, now.minusSeconds(runUpdatedAgoSeconds + 600), now.minusSeconds(runUpdatedAgoSeconds), "Old run 1", "master"),
                        WorkflowRunSummary(11L, "push", "completed", "failure", 1, now.minusSeconds(runUpdatedAgoSeconds + 300), now.minusSeconds(runUpdatedAgoSeconds), "Old run 2", "master"),
                    ),
                )

                override fun listRunJobs(
                    repo: String,
                    runId: Long,
                    attempt: Int,
                ): Result<List<WorkflowJobSummary>> {
                    jobsFetched++
                    return Result.success(emptyList())
                }

                override fun coreRateLimitRemaining() = Result.success(rateRemaining)
            }

        val summaryFile = tempDir.resolve("summary.md")
        val env = mapOf("GITHUB_STEP_SUMMARY" to summaryFile.toString())

        fun runExecute(
            skipIfIdleHours: Long?,
            out: StringWriter,
        ): Int =
            PerfReporter.execute(
                repoArg = "Pilleo/mazewall",
                branch = "master",
                runsLimit = 10,
                mode = PerfReportMode.CI,
                failOn = FailOnLevel.FAIL,
                skipIfIdleHours = skipIfIdleHours,
                client = fakeClient,
                now = now,
                env = env,
                out = PrintWriter(out, true),
                err = PrintWriter(StringWriter(), true),
            )

        // 1. Idle window skips per-run /jobs fetches cleanly
        val idleOut = StringWriter()
        assertEquals(0, runExecute(skipIfIdleHours = 6L, out = idleOut))
        assertEquals(0, jobsFetched)
        assertTrue("Idle" in idleOut.toString())

        // 2. Low rate limit skips /jobs fetch with explicit note, while fail-on=fail exits 1 due to 100% failure rate
        runUpdatedAgoSeconds = 60L
        rateRemaining = 50
        val lowQuotaOut = StringWriter()
        val exitCode = runExecute(skipIfIdleHours = null, out = lowQuotaOut)
        assertEquals(1, exitCode)
        assertEquals(0, jobsFetched)
        assertFalse(lowQuotaOut.toString().isBlank())
        assertTrue("rate-limit remaining=50" in lowQuotaOut.toString())

        // 3. LOCAL mode reads local pre-commit TSV and local disk cache directories
        val gradleHome = tempDir.resolve("gradle-home")
        val bcFile = gradleHome.resolve("caches/build-cache-1/sample.bin")
        val modFile = gradleHome.resolve("caches/modules-2/dep.jar")
        val tkFile = gradleHome.resolve("caches/mazewall-test-kit/tk.bin")
        val otherFile = gradleHome.resolve("caches/journal-1/lock.bin")
        Files.createDirectories(bcFile.parent)
        Files.createDirectories(modFile.parent)
        Files.createDirectories(tkFile.parent)
        Files.createDirectories(otherFile.parent)
        Files.write(bcFile, ByteArray(4096))
        Files.write(modFile, ByteArray(2048))
        Files.write(tkFile, ByteArray(1024))
        Files.write(otherFile, ByteArray(512))
        val containerTkFile = tempDir.resolve(".cache/mazewall/test-kit/c.bin")
        Files.createDirectories(containerTkFile.parent)
        Files.write(containerTkFile, ByteArray(256))
        val histFile = tempDir.resolve("precommit-history.tsv")
        Files.writeString(
            histFile,
            "timestamp_utc\tbranch\toutcome\tfailed_stage\tstaged_files\ttotal_s\tlock_wait_s\taudit_s\tgradle_s\tconfined_mode\tconfined_s\tbuild_logic_s\ttools_ci_s\n" +
                "2026-12-18T08:00:00Z\tmain\tpass\tnone\t1\t42\t0\t1\t40\tinline\t0\t0\t0\n",
        )
        val localOut = StringWriter()
        val localCode =
            PerfReporter.execute(
                repoArg = "Pilleo/mazewall",
                branch = "master",
                runsLimit = 10,
                mode = PerfReportMode.LOCAL,
                failOn = FailOnLevel.NONE,
                skipIfIdleHours = null,
                client = fakeClient,
                now = now,
                env =
                    mapOf(
                        "HOME" to tempDir.toString(),
                        "GRADLE_USER_HOME" to gradleHome.toString(),
                        "MAZEWALL_PRECOMMIT_HISTORY_FILE" to histFile.toString(),
                    ),
                out = PrintWriter(localOut, true),
                err = PrintWriter(StringWriter(), true),
            )
        assertEquals(0, localCode)
        assertTrue("Local Pre-Commit p50" in localOut.toString())
        assertTrue("Local Gradle Cache Disk Usage" in localOut.toString())
    }
}
