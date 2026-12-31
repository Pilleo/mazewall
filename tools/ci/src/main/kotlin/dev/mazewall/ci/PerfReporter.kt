package dev.mazewall.ci

import java.io.IOException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import kotlin.io.path.isDirectory
import kotlin.io.path.isRegularFile

internal enum class MetricStatus {
    PASS,
    WARN,
    FAIL,
}

internal enum class PerfReportMode(
    val cliValue: String,
) {
    AUTO("auto"),
    LOCAL("local"),
    CI("ci"),
    ;

    companion object {
        fun fromCliValue(raw: String): PerfReportMode? = entries.firstOrNull { it.cliValue == raw }
    }
}

internal enum class FailOnLevel(
    val cliValue: String,
) {
    NONE("none"),
    FAIL("fail"),
    WARN("warn"),
    ;

    companion object {
        fun fromCliValue(raw: String): FailOnLevel? = entries.firstOrNull { it.cliValue == raw }
    }
}

internal data class PerfThresholds(
    val cacheWarnBytes: Long = 7_000_000_000L,
    val cacheFailBytes: Long = 8_500_000_000L,
    val reclaimableWarnBytes: Long = 1_500_000_000L,
    val reclaimableFailBytes: Long = 3_000_000_000L,
    val nonDefaultRefWarnBytes: Long = 500_000_000L,
    val nonDefaultRefFailBytes: Long = 1_500_000_000L,
    val failureRateWarnPct: Double = 5.0,
    val failureRateFailPct: Double = 10.0,
    val prInfraFlakeWarnPct: Double = 5.0,
    val prInfraFlakeFailPct: Double = 15.0,
    val prFailureWarnPct: Double = 30.0,
    val baselineKernelP90WarnSeconds: Long = 660L,
    val coreQualityP90WarnSeconds: Long = 600L,
    val integrationsP90WarnSeconds: Long = 660L,
    val preCommitP50WarnSeconds: Long = 240L,
    val localDiskWarnBytes: Long = 15_000_000_000L,
)

internal data class LaneStat(
    val event: String,
    val jobName: String,
    val activeCount: Int,
    val fastSkippedCount: Int,
    val failCount: Int,
    val activeP50Seconds: Long,
    val activeP90Seconds: Long,
    val activeMaxSeconds: Long,
)

internal data class PreCommitEntry(
    val timestampUtc: String,
    val branch: String,
    val outcome: String,
    val failedStage: String,
    val totalSeconds: Long,
    val lockWaitSeconds: Long,
    val gradleSeconds: Long,
)

internal data class PreCommitStats(
    val totalRows: Int,
    val passCount: Int,
    val failCount: Int,
    val recentPassP50Seconds: Long,
    val recentPassP90Seconds: Long,
    val recentPassMaxSeconds: Long,
)

internal data class LocalDiskStats(
    val gradleCachesTotalBytes: Long,
    val gradleBuildCacheBytes: Long,
    val gradleModulesBytes: Long,
    val gradleTestKitBytes: Long,
    val containerGradleBytes: Long,
    val containerTestKitBytes: Long,
) {
    val totalBytes: Long get() = gradleCachesTotalBytes + containerGradleBytes + containerTestKitBytes
}

internal data class ScorecardCheck(
    val name: String,
    val value: String,
    val status: MetricStatus,
    val detail: String,
)

internal data class PerfReport(
    val repo: String,
    val analyzedRuns: Int,
    val completedRuns: Int,
    val nonCancelledRuns: Int,
    val failedRuns: Int,
    val failureRatePct: Double,
    val laneStats: List<LaneStat>,
    val prunePlan: PrunePlan,
    val preCommitStats: PreCommitStats?,
    val localDiskStats: LocalDiskStats?,
    val checks: List<ScorecardCheck>,
    val notes: List<String>,
) {
    val overallStatus: MetricStatus
        get() =
            when {
                checks.any { it.status == MetricStatus.FAIL } -> MetricStatus.FAIL
                checks.any { it.status == MetricStatus.WARN } -> MetricStatus.WARN
                else -> MetricStatus.PASS
            }
}

internal object PerfReporter {
    const val CI_WORKFLOW_FILE = "ci.yml"
    const val DEFAULT_RUN_LIMIT = 30
    const val MAX_RUN_LIMIT = 50
    const val MIN_RATE_LIMIT_REMAINING = 150

    private val CONDITIONAL_PRIMARY_STEPS: Map<String, Set<String>> = mapOf(
        "Baseline Privileged Kernel" to setOf("Run Privileged Kernel Gate"),
        "Confined Helper Kernel" to setOf("Run Fresh Confined Helper Kernel Tests"),
        "Mutation Validation" to setOf("Run PIT Mutation Coverage"),
        "Mutation Validation (core)" to setOf("Run PIT Mutation Coverage"),
        "Mutation Validation (portals-sbob)" to setOf("Run PIT Mutation Coverage"),
        "Mutation Validation (portals)" to setOf("Run PIT Mutation Coverage"),
        "Mutation Validation (sbob)" to setOf("Run PIT Mutation Coverage"),
        "Mutation Validation (sbob-spring)" to setOf("Run PIT Mutation Coverage"),
        "Tier E Host Quality" to setOf("Run Tier E Host Quality Checks"),
        "JVMTI-eBPF Host Quality" to setOf("Run JVMTI-eBPF Host Quality Checks"),
        "Integrations, Demos & Packaged Consumers" to setOf(
            "Run Build Logic Checks",
            "Run Tools CI Checks",
            "Run Plugin and Spring Integration Checks",
            "Run JVMTI-eBPF Host Quality Checks",
            "Run Demo Checks",
            "Run Spring Integration and Demo Checks",
            "Verify Packaged Consumers on JDK 25",
        ),
        "Native C++ & HotSpot Agentless Go" to setOf(
            "Run Native Stack Agent CMake and CTest",
            "Run HotSpot Agentless Go Unit and Vulnerability Gates",
            "Run JVM Enricher Go and eBPF Unit, Vulnerability, and Build Gates",
            "Run IG Enricher Go Unit, Vulnerability, and Build Gates",
        ),
    )

    private val INFRA_STEP_EXACT: Set<String> = setOf(
        "Checkout Code",
        "Setup JDK 25 & Gradle",
        "Set up Go",
        "Setup Podman Socket",
        "Prepare CI Tool",
        "Compute Container Gradle Cache Key",
        "Identify Confined Runner Image",
        "Identify Confined Gradle Inputs",
    )

    internal fun isPrInfraOrFlakeRun(
        run: WorkflowRunSummary,
        jobs: List<WorkflowJobSummary>,
    ): Boolean {
        if (run.runAttempt > 1 && run.conclusion == "success") return true
        if (run.conclusion == "timed_out" || run.conclusion == "startup_failure") return true
        if (run.conclusion == "success") return false
        for (job in jobs) {
            if (job.conclusion != "failure" && job.conclusion != "timed_out") continue
            val failedSteps = job.steps.filter { it.conclusion == "failure" || it.conclusion == "timed_out" }
            if (failedSteps.isEmpty()) return true
            if (failedSteps.any { it.name in INFRA_STEP_EXACT || it.name.startsWith("Restore ") || it.name.startsWith("Load ") }) {
                return true
            }
        }
        return false
    }

    fun isJobActive(job: WorkflowJobSummary): Boolean {
        if (job.conclusion == "skipped" || job.startedAt == null || job.completedAt == null) {
            return false
        }
        val primarySteps = CONDITIONAL_PRIMARY_STEPS[job.name] ?: return true
        val matching = job.steps.filter { it.name in primarySteps }
        if (matching.isEmpty()) {
            return true
        }
        return matching.any { it.conclusion != "skipped" && it.conclusion.isNotEmpty() }
    }

    fun parsePreCommitHistory(
        tsvText: String,
        recentPassLimit: Int = 20,
    ): PreCommitStats? {
        val lines =
            tsvText
                .lineSequence()
                .map(String::trimEnd)
                .filter { it.isNotEmpty() }
                .toList()
        if (lines.size <= 1) return null
        val rows = mutableListOf<PreCommitEntry>()
        for (line in lines.drop(1)) {
            val cols = line.split('\t')
            if (cols.size < 9) continue
            val totalS = cols[5].toLongOrNull() ?: continue
            val lockWaitS = cols[6].toLongOrNull() ?: 0L
            val gradleS = cols[8].toLongOrNull() ?: 0L
            rows.add(
                PreCommitEntry(
                    timestampUtc = cols[0],
                    branch = cols[1],
                    outcome = cols[2],
                    failedStage = cols[3],
                    totalSeconds = totalS,
                    lockWaitSeconds = lockWaitS,
                    gradleSeconds = gradleS,
                ),
            )
        }
        if (rows.isEmpty()) return null
        val passes = rows.filter { it.outcome == "pass" }.takeLast(recentPassLimit)
        val passTotals = passes.map { it.totalSeconds }.sorted()
        return PreCommitStats(
            totalRows = rows.size,
            passCount = rows.count { it.outcome == "pass" },
            failCount = rows.count { it.outcome != "pass" },
            recentPassP50Seconds = percentile(passTotals, 0.50),
            recentPassP90Seconds = percentile(passTotals, 0.90),
            recentPassMaxSeconds = passTotals.lastOrNull() ?: 0L,
        )
    }

    fun analyze(
        repo: String,
        runs: List<WorkflowRunSummary>,
        jobsByRunId: Map<Long, List<WorkflowJobSummary>>,
        caches: List<ActionsCacheEntry>,
        defaultBranch: String,
        preCommitStats: PreCommitStats?,
        localDiskStats: LocalDiskStats?,
        now: Instant,
        thresholds: PerfThresholds = PerfThresholds(),
        notes: List<String> = emptyList(),
    ): PerfReport {
        val completed = runs.filter { it.status == "completed" }
        val nonCancelled = completed.filter { it.conclusion != "cancelled" }
        val failedRuns = nonCancelled.count { it.conclusion != "success" }
        val failureRatePct = if (nonCancelled.isEmpty()) 0.0 else (failedRuns * 100.0) / nonCancelled.size

        val grouped = linkedMapOf<Pair<String, String>, MutableList<Pair<WorkflowJobSummary, Boolean>>>()
        for (run in nonCancelled) {
            val jobs = jobsByRunId[run.id].orEmpty()
            for (job in jobs) {
                if (job.name.startsWith("Publish ") || "\${{" in job.name) continue
                val active = isJobActive(job)
                grouped.getOrPut(run.event to job.name) { mutableListOf() }.add(job to active)
            }
        }

        val laneStats =
            grouped.entries
                .map { (key, entries) ->
                    val (event, jobName) = key
                    val activeDurations =
                        entries
                            .filter { it.second && it.first.startedAt != null && it.first.completedAt != null }
                            .map { Duration.between(it.first.startedAt, it.first.completedAt).seconds.coerceAtLeast(0L) }
                            .sorted()
                    LaneStat(
                        event = event,
                        jobName = jobName,
                        activeCount = entries.count { it.second },
                        fastSkippedCount = entries.count { !it.second },
                        failCount = entries.count { it.first.conclusion == "failure" },
                        activeP50Seconds = percentile(activeDurations, 0.50),
                        activeP90Seconds = percentile(activeDurations, 0.90),
                        activeMaxSeconds = activeDurations.lastOrNull() ?: 0L,
                    )
                }.sortedWith(compareBy<LaneStat> { it.event }.thenByDescending { it.activeP90Seconds }.thenBy { it.jobName })

        val masterRuns = nonCancelled.filter { it.event == "push" && (it.headBranch == defaultBranch || it.headBranch.isEmpty()) }
        val prRuns = nonCancelled.filter { it.event == "pull_request" }
        val prunePlan = MasterCachePruner.planPrune(caches, defaultBranch, now)
        val checks =
            buildChecks(
                masterRuns = masterRuns,
                prRuns = prRuns,
                jobsByRunId = jobsByRunId,
                laneStats = laneStats,
                prunePlan = prunePlan,
                preCommitStats = preCommitStats,
                localDiskStats = localDiskStats,
                thresholds = thresholds,
            )

        return PerfReport(
            repo = repo,
            analyzedRuns = runs.size,
            completedRuns = completed.size,
            nonCancelledRuns = nonCancelled.size,
            failedRuns = failedRuns,
            failureRatePct = failureRatePct,
            laneStats = laneStats,
            prunePlan = prunePlan,
            preCommitStats = preCommitStats,
            localDiskStats = localDiskStats,
            checks = checks,
            notes = notes,
        )
    }

    private fun buildChecks(
        masterRuns: List<WorkflowRunSummary>,
        prRuns: List<WorkflowRunSummary>,
        jobsByRunId: Map<Long, List<WorkflowJobSummary>>,
        laneStats: List<LaneStat>,
        prunePlan: PrunePlan,
        preCommitStats: PreCommitStats?,
        localDiskStats: LocalDiskStats?,
        thresholds: PerfThresholds,
    ): List<ScorecardCheck> {
        val checks = mutableListOf<ScorecardCheck>()
        checks.add(
            ScorecardCheck(
                name = "Actions Cache Total (10 GB cap)",
                value = MasterCachePruner.formatGiB(prunePlan.totalRepoBytesBefore),
                status = gradeHigh(prunePlan.totalRepoBytesBefore, thresholds.cacheWarnBytes, thresholds.cacheFailBytes),
                detail = "WARN >= ${MasterCachePruner.formatGiB(thresholds.cacheWarnBytes)}, FAIL >= ${MasterCachePruner.formatGiB(thresholds.cacheFailBytes)}",
            ),
        )
        checks.add(
            ScorecardCheck(
                name = "Reclaimable Master Caches",
                value = MasterCachePruner.formatGiB(prunePlan.reclaimableBytes),
                status = gradeHigh(prunePlan.reclaimableBytes, thresholds.reclaimableWarnBytes, thresholds.reclaimableFailBytes),
                detail = "WARN >= ${MasterCachePruner.formatGiB(thresholds.reclaimableWarnBytes)}, FAIL >= ${MasterCachePruner.formatGiB(thresholds.reclaimableFailBytes)}",
            ),
        )
        checks.add(
            ScorecardCheck(
                name = "Non-Default/PR Ref Caches",
                value = "${prunePlan.nonDefaultRefCount} (${MasterCachePruner.formatGiB(prunePlan.nonDefaultRefBytes)})",
                status = gradeHigh(prunePlan.nonDefaultRefBytes, thresholds.nonDefaultRefWarnBytes, thresholds.nonDefaultRefFailBytes),
                detail = "WARN >= ${MasterCachePruner.formatGiB(thresholds.nonDefaultRefWarnBytes)}",
            ),
        )
        val masterFailed = masterRuns.count { it.conclusion != "success" }
        val masterFailurePct = if (masterRuns.isEmpty()) 0.0 else (masterFailed * 100.0) / masterRuns.size
        val masterFailStatus =
            when {
                masterRuns.isEmpty() -> MetricStatus.PASS
                masterFailurePct > thresholds.failureRateFailPct && (masterRuns.size >= 10 || masterFailed >= 2) -> MetricStatus.FAIL
                masterFailurePct > thresholds.failureRateWarnPct -> MetricStatus.WARN
                else -> MetricStatus.PASS
            }
        checks.add(
            ScorecardCheck(
                name = "Master Push Failure Rate",
                value = "%.1f%% (%d/%d)".format(java.util.Locale.US, masterFailurePct, masterFailed, masterRuns.size),
                status = masterFailStatus,
                detail = "WARN > ${thresholds.failureRateWarnPct}%, FAIL > ${thresholds.failureRateFailPct}% (min 2 failures when n < 10)",
            ),
        )
        val prInfraFlakes = prRuns.count { isPrInfraOrFlakeRun(it, jobsByRunId[it.id].orEmpty()) }
        val prInfraFlakePct = if (prRuns.isEmpty()) 0.0 else (prInfraFlakes * 100.0) / prRuns.size
        val prInfraStatus =
            when {
                prRuns.isEmpty() -> MetricStatus.PASS
                prInfraFlakePct > thresholds.prInfraFlakeFailPct && prInfraFlakes >= 2 -> MetricStatus.FAIL
                prInfraFlakePct > thresholds.prInfraFlakeWarnPct -> MetricStatus.WARN
                else -> MetricStatus.PASS
            }
        checks.add(
            ScorecardCheck(
                name = "PR Infra / Flake Rate",
                value = "%.1f%% (%d/%d)".format(java.util.Locale.US, prInfraFlakePct, prInfraFlakes, prRuns.size),
                status = prInfraStatus,
                detail = "WARN > ${thresholds.prInfraFlakeWarnPct}%, FAIL > ${thresholds.prInfraFlakeFailPct}% (min 2 flakes)",
            ),
        )
        val prFailed = prRuns.count { it.conclusion != "success" }
        val prFailurePct = if (prRuns.isEmpty()) 0.0 else (prFailed * 100.0) / prRuns.size
        val prFailureStatus =
            when {
                prRuns.isEmpty() -> MetricStatus.PASS
                prFailurePct > thresholds.prFailureWarnPct -> MetricStatus.WARN
                else -> MetricStatus.PASS
            }
        checks.add(
            ScorecardCheck(
                name = "PR Failure Rate (Info)",
                value = "%.1f%% (%d/%d)".format(java.util.Locale.US, prFailurePct, prFailed, prRuns.size),
                status = prFailureStatus,
                detail = "Informational; WARN > ${thresholds.prFailureWarnPct}% (never FAIL)",
            ),
        )

        addLaneP90Check(checks, laneStats, "Baseline Privileged Kernel", thresholds.baselineKernelP90WarnSeconds)
        addLaneP90Check(checks, laneStats, "Core Host Quality", thresholds.coreQualityP90WarnSeconds)
        addLaneP90Check(checks, laneStats, "Integrations, Demos & Packaged Consumers", thresholds.integrationsP90WarnSeconds)
        addLaneP90Check(checks, laneStats, "Confined Helper Kernel", 600L)

        if (preCommitStats != null) {
            val status =
                if (preCommitStats.recentPassP50Seconds > thresholds.preCommitP50WarnSeconds) {
                    MetricStatus.WARN
                } else {
                    MetricStatus.PASS
                }
            checks.add(
                ScorecardCheck(
                    name = "Local Pre-Commit p50 (last 20 pass)",
                    value = formatDuration(preCommitStats.recentPassP50Seconds),
                    status = status,
                    detail =
                        "p90=${formatDuration(preCommitStats.recentPassP90Seconds)}, " +
                            "max=${formatDuration(preCommitStats.recentPassMaxSeconds)}, " +
                            "fail=${preCommitStats.failCount}/${preCommitStats.totalRows}",
                ),
            )
        }
        if (localDiskStats != null) {
            val status = if (localDiskStats.totalBytes > thresholds.localDiskWarnBytes) MetricStatus.WARN else MetricStatus.PASS
            checks.add(
                ScorecardCheck(
                    name = "Local Gradle Cache Disk Usage",
                    value = MasterCachePruner.formatGiB(localDiskStats.totalBytes),
                    status = status,
                    detail =
                        "caches=${MasterCachePruner.formatGiB(localDiskStats.gradleCachesTotalBytes)} " +
                            "(build-cache=${MasterCachePruner.formatGiB(localDiskStats.gradleBuildCacheBytes)}, " +
                            "modules=${MasterCachePruner.formatGiB(localDiskStats.gradleModulesBytes)}, " +
                            "test-kit=${MasterCachePruner.formatGiB(localDiskStats.gradleTestKitBytes)}), " +
                            "container=${MasterCachePruner.formatGiB(localDiskStats.containerGradleBytes)}, " +
                            "container-test-kit=${MasterCachePruner.formatGiB(localDiskStats.containerTestKitBytes)}",
                ),
            )
        }
        return checks
    }

    private fun addLaneP90Check(
        checks: MutableList<ScorecardCheck>,
        laneStats: List<LaneStat>,
        jobName: String,
        warnSeconds: Long,
    ) {
        val matching = laneStats.filter { it.jobName == jobName && it.activeCount > 0 }
        if (matching.isEmpty()) return
        val maxP90 = matching.maxOf { it.activeP90Seconds }
        val status = if (maxP90 > warnSeconds) MetricStatus.WARN else MetricStatus.PASS
        checks.add(
            ScorecardCheck(
                name = "Active p90: $jobName",
                value = formatDuration(maxP90),
                status = status,
                detail = "WARN > ${formatDuration(warnSeconds)}",
            ),
        )
    }

    private fun gradeHigh(
        value: Long,
        warn: Long,
        fail: Long,
    ): MetricStatus =
        when {
            value >= fail -> MetricStatus.FAIL
            value >= warn -> MetricStatus.WARN
            else -> MetricStatus.PASS
        }

    fun renderMarkdown(report: PerfReport): String {
        val sb = StringBuilder()
        sb.appendLine("## CI & Local Build Performance Scorecard (`${report.overallStatus}`): `${report.repo}`")
        sb.appendLine()
        sb.appendLine("Analyzed **${report.nonCancelledRuns}** non-cancelled runs (out of ${report.analyzedRuns} fetched, ${report.completedRuns} completed).")
        if (report.notes.isNotEmpty()) {
            sb.appendLine()
            for (note in report.notes) {
                sb.appendLine("> $note")
            }
        }
        sb.appendLine()
        sb.appendLine("| Check | Observed | Status | Threshold / Detail |")
        sb.appendLine("|---|---:|---|---|")
        for (check in report.checks) {
            sb.appendLine("| ${check.name} | ${check.value} | **${check.status}** | ${check.detail} |")
        }

        if (report.laneStats.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("### CI Active vs Fast-Skipped Lanes")
            sb.appendLine()
            sb.appendLine("| Event | Job | Active | Fast-Skipped | Failed | Active p50 | Active p90 | Active Max |")
            sb.appendLine("|---|---|---:|---:|---:|---:|---:|---:|")
            for (row in report.laneStats) {
                sb.appendLine(
                    "| `${row.event}` | ${row.jobName} | ${row.activeCount} | ${row.fastSkippedCount} | ${row.failCount} | " +
                        "${formatDuration(row.activeP50Seconds)} | ${formatDuration(row.activeP90Seconds)} | ${formatDuration(row.activeMaxSeconds)} |",
                )
            }
        }

        sb.appendLine()
        sb.appendLine("### GitHub Actions Cache Breakdown (`${MasterCachePruner.formatGiB(report.prunePlan.totalRepoBytesBefore)}`)")
        sb.appendLine()
        sb.appendLine("| Cache Family | Entries | Size | Reclaimable on `${report.prunePlan.defaultBranch}` |")
        sb.appendLine("|---|---:|---:|---:|")
        for (row in report.prunePlan.summaryByFamily.take(12)) {
            sb.appendLine("| `${row.familyName}` | ${row.totalCount} | ${MasterCachePruner.formatMiB(row.totalBytes)} | ${MasterCachePruner.formatMiB(row.deleteBytes)} |")
        }
        return sb.toString().trimEnd()
    }

    fun execute(
        repoArg: String?,
        branch: String,
        runsLimit: Int,
        mode: PerfReportMode,
        failOn: FailOnLevel,
        skipIfIdleHours: Long?,
        client: GitHubApiClient = GhCliClient,
        now: Instant = Instant.now(),
        env: Map<String, String> = System.getenv(),
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        val boundedRuns = runsLimit.coerceIn(1, MAX_RUN_LIMIT)
        val effectiveCiMode =
            when (mode) {
                PerfReportMode.CI -> true
                PerfReportMode.LOCAL -> false
                PerfReportMode.AUTO -> env["GITHUB_ACTIONS"]?.equals("true", ignoreCase = true) == true
            }

        val repo =
            repoArg?.takeIf { it.isNotBlank() }
                ?: env["GITHUB_REPOSITORY"]?.takeIf { it.isNotBlank() }
                ?: client.resolveDefaultRepo().getOrElse { failure ->
                    err.println("ERROR: Unable to resolve repository: ${failure.message}")
                    return 1
                }

        val caches =
            client.listCaches(repo).getOrElse { failure ->
                err.println("ERROR: Unable to list Actions caches for $repo: ${failure.message}")
                return 1
            }
        val runs =
            client.listWorkflowRuns(repo, CI_WORKFLOW_FILE, boundedRuns).getOrElse { failure ->
                err.println("ERROR: Unable to list workflow runs for $repo: ${failure.message}")
                return 1
            }

        if (skipIfIdleHours != null && skipIfIdleHours > 0) {
            val cutoff = now.minus(Duration.ofHours(skipIfIdleHours))
            val recentCompleted = runs.count { it.status == "completed" && !it.updatedAt.isBefore(cutoff) }
            val preCheckPlan = MasterCachePruner.planPrune(caches, branch, now)
            if (recentCompleted == 0 && preCheckPlan.totalRepoBytesBefore < PerfThresholds().cacheWarnBytes) {
                val msg =
                    "## CI Perf Report Skipped (Idle)\n\n" +
                        "No completed `$CI_WORKFLOW_FILE` runs in the last ${skipIfIdleHours}h and cache usage " +
                        "(${MasterCachePruner.formatGiB(preCheckPlan.totalRepoBytesBefore)}) is below warning threshold."
                out.println(msg)
                MasterCachePruner.appendSummaryIfConfigured(env, msg, err)
                return 0
            }
        }

        val notes = mutableListOf<String>()
        val remainingQuota = client.coreRateLimitRemaining().getOrNull()
        val jobsByRunId = linkedMapOf<Long, List<WorkflowJobSummary>>()
        if (remainingQuota != null && remainingQuota < MIN_RATE_LIMIT_REMAINING) {
            notes.add("Skipped per-run job details: GitHub REST core rate-limit remaining=$remainingQuota (< $MIN_RATE_LIMIT_REMAINING).")
        } else {
            for (run in runs) {
                if (run.status != "completed") continue
                client
                    .listRunJobs(repo, run.id, run.runAttempt)
                    .onSuccess { jobs ->
                        jobsByRunId[run.id] = jobs
                    }.onFailure { failure ->
                        notes.add("Failed fetching jobs for run ${run.id}: ${failure.message}")
                    }
            }
        }

        val preCommitStats = if (effectiveCiMode) null else readLocalPreCommitStats(env)
        val localDiskStats = if (effectiveCiMode) null else readLocalDiskStats(env)

        val report =
            analyze(
                repo = repo,
                runs = runs,
                jobsByRunId = jobsByRunId,
                caches = caches,
                defaultBranch = branch,
                preCommitStats = preCommitStats,
                localDiskStats = localDiskStats,
                now = now,
                notes = notes,
            )

        val md = renderMarkdown(report)
        out.println(md)
        MasterCachePruner.appendSummaryIfConfigured(env, md, err)

        val shouldFail =
            when (failOn) {
                FailOnLevel.NONE -> false
                FailOnLevel.FAIL -> report.overallStatus == MetricStatus.FAIL
                FailOnLevel.WARN -> report.overallStatus == MetricStatus.WARN || report.overallStatus == MetricStatus.FAIL
            }
        return if (shouldFail) 1 else 0
    }

    private fun readLocalPreCommitStats(env: Map<String, String>): PreCommitStats? {
        val xdgCache = env["XDG_CACHE_HOME"]?.takeIf { it.isNotBlank() } ?: "${env["HOME"].orEmpty()}/.cache"
        val historyPath =
            Path.of(
                env["MAZEWALL_PRECOMMIT_HISTORY_FILE"]?.takeIf { it.isNotBlank() }
                    ?: "$xdgCache/mazewall/precommit-history.tsv",
            )
        if (!historyPath.isRegularFile()) return null
        return try {
            parsePreCommitHistory(Files.readString(historyPath, Charsets.UTF_8))
        } catch (_: IOException) {
            null
        }
    }

    private fun readLocalDiskStats(env: Map<String, String>): LocalDiskStats? {
        val home = env["HOME"]?.takeIf { it.isNotBlank() } ?: return null
        val gradleUserHome = env["GRADLE_USER_HOME"]?.takeIf { it.isNotBlank() } ?: "$home/.gradle"
        val xdgCache = env["XDG_CACHE_HOME"]?.takeIf { it.isNotBlank() } ?: "$home/.cache"
        val cachesDir = Path.of(gradleUserHome, "caches")
        var cachesTotal = 0L
        var buildCache = 0L
        var modules = 0L
        var testKit = 0L
        if (cachesDir.isDirectory()) {
            try {
                Files.list(cachesDir).use { children ->
                    children.forEach { child ->
                        val size =
                            if (child.isRegularFile()) {
                                try {
                                    Files.size(child)
                                } catch (_: IOException) {
                                    0L
                                }
                            } else {
                                directorySizeBytes(child)
                            }
                        cachesTotal += size
                        when (child.fileName?.toString()) {
                            "build-cache-1" -> buildCache = size
                            "modules-2" -> modules = size
                            "mazewall-test-kit" -> testKit = size
                        }
                    }
                }
            } catch (_: IOException) {
                // Best-effort local disk telemetry.
            }
        }
        return LocalDiskStats(
            gradleCachesTotalBytes = cachesTotal,
            gradleBuildCacheBytes = buildCache,
            gradleModulesBytes = modules,
            gradleTestKitBytes = testKit,
            containerGradleBytes = directorySizeBytes(Path.of(xdgCache, "mazewall/container-gradle")),
            containerTestKitBytes = directorySizeBytes(Path.of(xdgCache, "mazewall/test-kit")),
        )
    }

    internal fun directorySizeBytes(root: Path): Long {
        if (!root.isDirectory()) return 0L
        return try {
            Files.walk(root).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) }
                    .mapToLong { path ->
                        try {
                            Files.size(path)
                        } catch (_: IOException) {
                            0L
                        }
                    }.sum()
            }
        } catch (_: IOException) {
            0L
        }
    }

    internal fun percentile(
        sortedValues: List<Long>,
        quantile: Double,
    ): Long {
        if (sortedValues.isEmpty()) return 0L
        val idx = ((sortedValues.size - 1) * quantile).toInt().coerceIn(0, sortedValues.lastIndex)
        return sortedValues[idx]
    }

    internal fun formatDuration(seconds: Long): String {
        if (seconds < 60L) return "${seconds}s"
        val mins = seconds / 60L
        val secs = seconds % 60L
        return if (secs == 0L) "${mins}m" else "${mins}m${secs}s"
    }
}
