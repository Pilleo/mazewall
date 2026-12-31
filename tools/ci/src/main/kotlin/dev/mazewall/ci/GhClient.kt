package dev.mazewall.ci

import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import java.io.IOException
import java.time.Instant

internal sealed interface DeleteCacheResult {
    data object Deleted : DeleteCacheResult

    data object AlreadyGone : DeleteCacheResult

    data class Failed(
        val message: String,
    ) : DeleteCacheResult
}

internal data class ActionsCacheEntry(
    val id: Long,
    val key: String,
    val ref: String,
    val sizeInBytes: Long,
    val createdAt: Instant,
    val lastAccessedAt: Instant,
)

internal data class WorkflowRunSummary(
    val id: Long,
    val event: String,
    val status: String,
    val conclusion: String,
    val runAttempt: Int,
    val createdAt: Instant,
    val updatedAt: Instant,
    val displayTitle: String,
    val headBranch: String = "",
)

internal data class JobStepSummary(
    val name: String,
    val conclusion: String,
)

internal data class WorkflowJobSummary(
    val id: Long,
    val name: String,
    val conclusion: String,
    val startedAt: Instant?,
    val completedAt: Instant?,
    val steps: List<JobStepSummary>,
)

internal interface GitHubApiClient {
    fun resolveDefaultRepo(): Result<String>

    fun listCaches(repo: String): Result<List<ActionsCacheEntry>>

    fun deleteCache(
        repo: String,
        id: Long,
    ): DeleteCacheResult

    fun countActiveRuns(
        repo: String,
        branch: String,
        excludeRunId: Long? = null,
    ): Result<Int>

    fun listWorkflowRuns(
        repo: String,
        workflowFile: String,
        limit: Int,
    ): Result<List<WorkflowRunSummary>>

    fun listRunJobs(
        repo: String,
        runId: Long,
        attempt: Int,
    ): Result<List<WorkflowJobSummary>>

    fun coreRateLimitRemaining(): Result<Int>
}

internal object JsonParser {
    private const val MAX_JSON_CODE_POINTS = 32 * 1024 * 1024

    fun parse(rawText: String): Result<Any?> {
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setAllowRecursiveKeys(false)
                .setMaxAliasesForCollections(50)
                .setCodePointLimit(MAX_JSON_CODE_POINTS)
                .build()
        return try {
            Result.success(Load(settings).loadFromString(rawText))
        } catch (failure: YamlEngineException) {
            Result.failure(IllegalArgumentException("Invalid JSON response: ${failure.message ?: "parse error"}"))
        }
    }

    fun asMap(value: Any?): Map<String, Any?>? {
        val raw = value as? Map<*, *> ?: return null
        val out = linkedMapOf<String, Any?>()
        for ((k, v) in raw) {
            out[k.toString()] = v
        }
        return out
    }

    fun asList(value: Any?): List<Any?>? = value as? List<*>

    fun stringField(
        map: Map<String, Any?>,
        key: String,
    ): String? = map[key] as? String

    fun longField(
        map: Map<String, Any?>,
        key: String,
    ): Long? = (map[key] as? Number)?.toLong()

    fun intField(
        map: Map<String, Any?>,
        key: String,
    ): Int? = (map[key] as? Number)?.toInt()

    fun instantField(
        map: Map<String, Any?>,
        key: String,
    ): Instant? =
        (map[key] as? String)?.let { raw ->
            try {
                Instant.parse(raw)
            } catch (_: Exception) {
                null
            }
        }
}

private fun execGh(args: List<String>): ProcessOutcome =
    try {
        val process = ProcessBuilder(listOf("gh") + args).start()
        var stdout = ByteArray(0)
        var stderr = ByteArray(0)
        val outThread = Thread { stdout = process.inputStream.readBytes() }
        val errThread = Thread { stderr = process.errorStream.readBytes() }
        outThread.start()
        errThread.start()
        val exitCode = process.waitFor()
        outThread.join()
        errThread.join()
        ProcessOutcome(exitCode, stdout, stderr)
    } catch (failure: IOException) {
        ProcessOutcome(127, ByteArray(0), (failure.message ?: "gh I/O error").toByteArray(Charsets.UTF_8))
    }

internal class GhCliClient(
    private val ghRunner: (List<String>) -> ProcessOutcome = ::execGh,
) : GitHubApiClient {
    companion object : GitHubApiClient by GhCliClient()

    override fun resolveDefaultRepo(): Result<String> {
        val outcome = runGh("repo", "view", "--json", "nameWithOwner")
        if (outcome.exitCode != 0) {
            return Result.failure(IllegalStateException(formatGhError("gh repo view", outcome)))
        }
        val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
        val root = JsonParser.asMap(JsonParser.parse(text).getOrElse { return Result.failure(it) })
            ?: return Result.failure(IllegalStateException("Expected JSON object from gh repo view"))
        val nameWithOwner = JsonParser.stringField(root, "nameWithOwner")?.trim().orEmpty()
        if (nameWithOwner.isEmpty() || "/" !in nameWithOwner) {
            return Result.failure(IllegalStateException("Unable to determine repository from gh repo view"))
        }
        return Result.success(nameWithOwner)
    }

    override fun listCaches(repo: String): Result<List<ActionsCacheEntry>> {
        val outcome = runGh("api", "--paginate", "--slurp", "repos/$repo/actions/caches?per_page=100")
        if (outcome.exitCode != 0) {
            return Result.failure(IllegalStateException(formatGhError("list actions caches", outcome)))
        }
        val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
        val parsed = JsonParser.parse(text).getOrElse { return Result.failure(it) }
        val pages =
            when (parsed) {
                is List<*> -> parsed
                is Map<*, *> -> listOf(parsed)
                else -> return Result.failure(IllegalStateException("Unexpected JSON type from actions/caches"))
            }
        val entries = mutableListOf<ActionsCacheEntry>()
        for (rawPage in pages) {
            val page = JsonParser.asMap(rawPage)
                ?: return Result.failure(IllegalStateException("Expected cache page JSON object"))
            val items = JsonParser.asList(page["actions_caches"]) ?: emptyList()
            for (rawItem in items) {
                val item = JsonParser.asMap(rawItem)
                    ?: return Result.failure(IllegalStateException("Expected cache entry JSON object"))
                val id = JsonParser.longField(item, "id")
                    ?: return Result.failure(IllegalStateException("Cache entry missing id"))
                val key = JsonParser.stringField(item, "key")
                    ?: return Result.failure(IllegalStateException("Cache entry $id missing key"))
                val ref = JsonParser.stringField(item, "ref")
                    ?: return Result.failure(IllegalStateException("Cache entry $id missing ref"))
                val size = JsonParser.longField(item, "size_in_bytes")
                    ?: return Result.failure(IllegalStateException("Cache entry $id missing size_in_bytes"))
                val createdAt = JsonParser.instantField(item, "created_at")
                    ?: return Result.failure(IllegalStateException("Cache entry $id invalid created_at"))
                val lastAccessedAt = JsonParser.instantField(item, "last_accessed_at") ?: createdAt
                entries.add(ActionsCacheEntry(id, key, ref, size, createdAt, lastAccessedAt))
            }
        }
        return Result.success(entries)
    }

    override fun deleteCache(
        repo: String,
        id: Long,
    ): DeleteCacheResult {
        val outcome = runGh("api", "--method", "DELETE", "repos/$repo/actions/caches/$id")
        if (outcome.exitCode == 0) {
            return DeleteCacheResult.Deleted
        }
        val msg = formatGhError("delete cache $id", outcome)
        if ("404" in msg || "Not Found" in msg) {
            return DeleteCacheResult.AlreadyGone
        }
        return DeleteCacheResult.Failed(msg)
    }

    override fun countActiveRuns(
        repo: String,
        @Suppress("UNUSED_PARAMETER") branch: String,
        excludeRunId: Long?,
    ): Result<Int> {
        var total = 0
        for (status in listOf("in_progress", "queued")) {
            val outcome = runGh("api", "repos/$repo/actions/runs?status=$status&per_page=100")
            if (outcome.exitCode != 0) {
                return Result.failure(IllegalStateException(formatGhError("list $status runs", outcome)))
            }
            val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
            val root = JsonParser.asMap(JsonParser.parse(text).getOrElse { return Result.failure(it) })
                ?: return Result.failure(IllegalStateException("Expected JSON object from actions/runs?status=$status"))
            val rawRuns = JsonParser.asList(root["workflow_runs"])
                ?: return Result.failure(IllegalStateException("Missing workflow_runs from actions/runs?status=$status"))
            val totalCount = JsonParser.intField(root, "total_count")
                ?: return Result.failure(IllegalStateException("Missing total_count from actions/runs?status=$status"))
            var active = 0
            for (rawRun in rawRuns) {
                val item = JsonParser.asMap(rawRun) ?: continue
                val path = JsonParser.stringField(item, "path").orEmpty()
                val name = JsonParser.stringField(item, "name").orEmpty()
                val id = JsonParser.longField(item, "id")
                val isSelf = excludeRunId != null && id == excludeRunId
                val isCleanup = path == ".github/workflows/cache-cleanup.yml" || name == "Cleanup Closed PR Caches"
                if (!isSelf && !isCleanup) {
                    active++
                }
            }
            val overflow = (totalCount - rawRuns.size).coerceAtLeast(0)
            total += active + overflow
        }
        return Result.success(total)
    }

    override fun listWorkflowRuns(
        repo: String,
        workflowFile: String,
        limit: Int,
    ): Result<List<WorkflowRunSummary>> {
        val perPage = limit.coerceIn(1, 100)
        val outcome = runGh("api", "repos/$repo/actions/workflows/$workflowFile/runs?per_page=$perPage")
        if (outcome.exitCode != 0) {
            return Result.failure(IllegalStateException(formatGhError("list workflow runs", outcome)))
        }
        val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
        val root = JsonParser.asMap(JsonParser.parse(text).getOrElse { return Result.failure(it) })
            ?: return Result.failure(IllegalStateException("Expected JSON object from workflow runs"))
        val rawRuns = JsonParser.asList(root["workflow_runs"]) ?: emptyList()
        val runs = mutableListOf<WorkflowRunSummary>()
        for (rawRun in rawRuns.take(limit)) {
            val item = JsonParser.asMap(rawRun) ?: continue
            val id = JsonParser.longField(item, "id") ?: continue
            val createdAt = JsonParser.instantField(item, "created_at") ?: continue
            val updatedAt = JsonParser.instantField(item, "updated_at") ?: createdAt
            runs.add(
                WorkflowRunSummary(
                    id = id,
                    event = JsonParser.stringField(item, "event").orEmpty(),
                    status = JsonParser.stringField(item, "status").orEmpty(),
                    conclusion = JsonParser.stringField(item, "conclusion").orEmpty(),
                    runAttempt = JsonParser.intField(item, "run_attempt") ?: 1,
                    createdAt = createdAt,
                    updatedAt = updatedAt,
                    displayTitle = JsonParser.stringField(item, "display_title").orEmpty(),
                    headBranch = JsonParser.stringField(item, "head_branch").orEmpty(),
                ),
            )
        }
        return Result.success(runs)
    }

    override fun listRunJobs(
        repo: String,
        runId: Long,
        attempt: Int,
    ): Result<List<WorkflowJobSummary>> {
        val path =
            if (attempt > 1) {
                "repos/$repo/actions/runs/$runId/attempts/$attempt/jobs?per_page=100"
            } else {
                "repos/$repo/actions/runs/$runId/jobs?per_page=100"
            }
        val outcome = runGh("api", path)
        if (outcome.exitCode != 0) {
            return Result.failure(IllegalStateException(formatGhError("list jobs for run $runId", outcome)))
        }
        val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
        val root = JsonParser.asMap(JsonParser.parse(text).getOrElse { return Result.failure(it) })
            ?: return Result.failure(IllegalStateException("Expected JSON object from run jobs"))
        val rawJobs = JsonParser.asList(root["jobs"]) ?: emptyList()
        val jobs = mutableListOf<WorkflowJobSummary>()
        for (rawJob in rawJobs) {
            val item = JsonParser.asMap(rawJob) ?: continue
            val id = JsonParser.longField(item, "id") ?: continue
            val name = JsonParser.stringField(item, "name").orEmpty()
            val rawSteps = JsonParser.asList(item["steps"]) ?: emptyList()
            val steps =
                rawSteps.mapNotNull { rawStep ->
                    val step = JsonParser.asMap(rawStep) ?: return@mapNotNull null
                    JobStepSummary(
                        name = JsonParser.stringField(step, "name").orEmpty(),
                        conclusion = JsonParser.stringField(step, "conclusion").orEmpty(),
                    )
                }
            jobs.add(
                WorkflowJobSummary(
                    id = id,
                    name = name,
                    conclusion = JsonParser.stringField(item, "conclusion").orEmpty(),
                    startedAt = JsonParser.instantField(item, "started_at"),
                    completedAt = JsonParser.instantField(item, "completed_at"),
                    steps = steps,
                ),
            )
        }
        return Result.success(jobs)
    }

    override fun coreRateLimitRemaining(): Result<Int> {
        val outcome = runGh("api", "rate_limit")
        if (outcome.exitCode != 0) {
            return Result.failure(IllegalStateException(formatGhError("rate_limit", outcome)))
        }
        val text = decodeStrictUtf8(outcome.stdout).getOrElse { return Result.failure(it) }
        val root = JsonParser.asMap(JsonParser.parse(text).getOrElse { return Result.failure(it) })
            ?: return Result.failure(IllegalStateException("Expected JSON object from rate_limit"))
        val resources = JsonParser.asMap(root["resources"])
        val core = JsonParser.asMap(resources?.get("core"))
        val remaining = core?.let { JsonParser.intField(it, "remaining") }
            ?: return Result.failure(IllegalStateException("Missing resources.core.remaining from rate_limit"))
        return Result.success(remaining)
    }

    private fun runGh(vararg args: String): ProcessOutcome = ghRunner(args.toList())

    private fun formatGhError(
        op: String,
        outcome: ProcessOutcome,
    ): String {
        val stderr = decodeStrictUtf8(outcome.stderr).getOrElse { "<non-UTF-8 stderr>" }.trim()
        return "$op failed (exit ${outcome.exitCode}): ${stderr.ifEmpty { "no stderr" }}"
    }
}
