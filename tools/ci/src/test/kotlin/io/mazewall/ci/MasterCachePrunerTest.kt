package io.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

class MasterCachePrunerTest {
    private val now: Instant = Instant.parse("2026-12-18T10:00:00Z")

    private fun entry(
        id: Long,
        key: String,
        size: Long = 100_000_000L,
        createdHoursAgo: Long = 10L,
        accessedHoursAgo: Long = 5L,
        ref: String = "refs/heads/master",
    ): ActionsCacheEntry =
        ActionsCacheEntry(
            id = id,
            key = key,
            ref = ref,
            sizeInBytes = size,
            createdAt = now.minusSeconds(createdHoursAgo * 3600L),
            lastAccessedAt = now.minusSeconds(accessedHoursAgo * 3600L),
        )

    @Test
    fun `classifies live key families accurately and fails closed on unknown keys`() {
        val k1 = "936071e43cbe311a"
        val sha40 = "bfa7cb54516348425f30f26e79e1121c6de9872e"
        val hash64a = "a".repeat(64)
        val hash64b = "b".repeat(64)

        val container =
            MasterCachePruner.classifyMasterCacheKey(
                "container-gradle-build-cache-v2-Linux-X64-$k1-$hash64a-$hash64b-$sha40",
            )
        assertTrue(container is CacheFamily.Partitioned)
        assertEquals("Linux-X64-$k1", (container as CacheFamily.Partitioned).bucketKey)

        val confined =
            MasterCachePruner.classifyMasterCacheKey(
                "confined-task-outputs-v3-Linux-X64-sha256:$hash64a-$k1-$hash64b-$sha40",
            )
        assertTrue(confined is CacheFamily.Partitioned)
        assertEquals("Linux-X64-sha256:$hash64a-$k1", (confined as CacheFamily.Partitioned).bucketKey)

        val gradleHome =
            MasterCachePruner.classifyMasterCacheKey(
                "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$sha40",
            )
        assertTrue(gradleHome is CacheFamily.Partitioned)
        assertEquals("Linux-X64|core-quality", (gradleHome as CacheFamily.Partitioned).bucketKey)

        val opaque = MasterCachePruner.classifyMasterCacheKey("gradle-build-cache-v2-7ecd939a4d9bef482411f40091abc698")
        assertTrue(opaque is CacheFamily.OpaqueGradleSubcache)
        assertEquals("gradle-build-cache-v2", opaque.familyName)

        assertTrue(MasterCachePruner.classifyMasterCacheKey("podman-runner-v2-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("mystery-future-cache-v9-abc") is CacheFamily.Unclassified)
    }

    @Test
    fun `preserves dual kernels, per-job gradle homes, grace windows, non-default refs, and unknown keys`() {
        val k1 = "936071e43cbe311a"
        val k2 = "ad071e56a42ddf8c"
        val img = "sha256:${"2".repeat(64)}"
        val h1 = "3".repeat(64)
        val h2 = "4".repeat(64)
        val shaOld = "0".repeat(40)
        val shaNew = "1".repeat(40)
        val shaGrace = "2".repeat(40)

        val caches =
            listOf(
                // Container caches across 2 kernels + superseded old SHA
                entry(1L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaOld", 400_000_000L, createdHoursAgo = 12, accessedHoursAgo = 8),
                entry(2L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaNew", 410_000_000L, createdHoursAgo = 3, accessedHoursAgo = 3),
                entry(3L, "container-gradle-build-cache-v2-Linux-X64-$k2-$h1-$h2-$shaNew", 405_000_000L, createdHoursAgo = 4, accessedHoursAgo = 4),
                // 3 separate gradle-home-v2 jobs + old superseded core-quality (one within grace window, one old)
                entry(4L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 20, accessedHoursAgo = 10),
                entry(5L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaGrace", 18_000_000L, createdHoursAgo = 5, accessedHoursAgo = 1).copy(
                    lastAccessedAt = now.minusSeconds(15L * 60L),
                ),
                entry(6L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNew", 18_000_000L, createdHoursAgo = 0, accessedHoursAgo = 0),
                entry(7L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 21_000_000L, createdHoursAgo = 15, accessedHoursAgo = 12),
                entry(8L, "gradle-home-v2|Linux-X64|mutation-tests[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 15, accessedHoursAgo = 12),
                // Confined outputs across 2 kernels + tie on created_at broken by id
                entry(9L, "confined-task-outputs-v3-Linux-X64-$img-$k1-$h1-$shaOld", 137_000_000L, createdHoursAgo = 10, accessedHoursAgo = 10),
                entry(10L, "confined-task-outputs-v3-Linux-X64-$img-$k1-$h1-$shaNew", 142_000_000L, createdHoursAgo = 10, accessedHoursAgo = 10),
                entry(11L, "confined-task-outputs-v3-Linux-X64-$img-$k2-$h1-$shaNew", 140_000_000L, createdHoursAgo = 6, accessedHoursAgo = 6),
                // Non-default ref cache must NEVER be deleted
                entry(12L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 50, accessedHoursAgo = 50, ref = "refs/pull/42/merge"),
                // Unknown cache must NEVER be deleted
                entry(13L, "unknown-v1-cache-key", 50_000_000L, createdHoursAgo = 50, accessedHoursAgo = 50),
            )

        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }

        assertTrue(byId.getValue(1L).delete)
        assertFalse(byId.getValue(2L).delete)
        assertFalse(byId.getValue(3L).delete) // preserves second kernel
        assertTrue(byId.getValue(4L).delete)
        assertFalse(byId.getValue(5L).delete) // <30m last_accessed grace window
        assertTrue(byId.getValue(5L).reason is PruneDecisionReason.SkipGraceWindow)
        assertFalse(byId.getValue(6L).delete)
        assertFalse(byId.getValue(7L).delete) // preserves integrations-and-consumers
        assertFalse(byId.getValue(8L).delete) // preserves mutation-tests
        assertTrue(byId.getValue(9L).delete) // lower id lost tie
        assertFalse(byId.getValue(10L).delete) // higher id won tie
        assertFalse(byId.getValue(11L).delete)
        assertFalse(12L in byId) // non-default ref untouched
        assertFalse(byId.getValue(13L).delete)
        assertEquals(listOf("unknown-v1-cache-key"), plan.unclassifiedKeys)
    }

    @Test
    fun `protects top-3 opaque setup-gradle subcaches and 1h age floor above 6_0 GB`() {
        val caches =
            (1L..6L).map { idx ->
                entry(
                    id = idx,
                    key = "gradle-build-cache-v2-${idx.toString().padStart(32, 'a')}",
                    size = 1_500_000_000L,
                    createdHoursAgo = 10L + idx,
                    accessedHoursAgo = idx, // id=1..3 most recently accessed, id=4..6 older >= 4h
                )
            } +
                entry(
                    id = 7L,
                    key = "gradle-build-cache-v2-${"7".padStart(32, 'a')}",
                    size = 500_000_000L,
                    createdHoursAgo = 0L,
                    accessedHoursAgo = 0L,
                ).copy(
                    createdAt = now.minusSeconds(30L * 60L),
                    lastAccessedAt = now.minusSeconds(30L * 60L), // beyond top-3 but protected by < 1h age floor
                )
        // Total = 9.5 GB > 6.0 GB. Order of overflow trimming (oldest accessed first): id=6, id=5, id=4.
        // After deleting 6 (1.5 GB), 5 (1.5 GB), and 4 (1.5 GB): 9.5 - 4.5 = 5.0 GB <= 6.0 GB.
        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(1L).delete)
        assertFalse(byId.getValue(3L).delete)
        assertFalse(byId.getValue(7L).delete) // < 1h age floor protects recent entry beyond top-3
        assertTrue(byId.getValue(6L).delete)
        assertTrue(byId.getValue(5L).delete)
        assertTrue(byId.getValue(4L).delete)
    }

    @Test
    fun `execute honors active-run abort, dry-run vs apply, and 404 AlreadyGone tolerance`(
        @TempDir tempDir: Path,
    ) {
        val shaOld = "0".repeat(40)
        val shaNew = "1".repeat(40)
        val k1 = "936071e43cbe311a"
        val h1 = "3".repeat(64)
        val h2 = "4".repeat(64)
        val sampleCaches =
            listOf(
                entry(1L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaOld", 400_000_000L),
                entry(2L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaNew", 400_000_000L, createdHoursAgo = 1, accessedHoursAgo = 1),
            )

        val deletedIds = mutableListOf<Long>()
        var activeRuns = 1
        var deleteResult: DeleteCacheResult = DeleteCacheResult.AlreadyGone
        val fakeClient =
            object : GitHubApiClient {
                override fun resolveDefaultRepo() = Result.success("Pilleo/mazewall")

                override fun listCaches(repo: String) = Result.success(sampleCaches)

                override fun deleteCache(
                    repo: String,
                    id: Long,
                ): DeleteCacheResult {
                    deletedIds.add(id)
                    return deleteResult
                }

                override fun countActiveRuns(
                    repo: String,
                    branch: String,
                ) = Result.success(activeRuns)

                override fun listWorkflowRuns(
                    repo: String,
                    workflowFile: String,
                    limit: Int,
                ) = Result.success(emptyList<WorkflowRunSummary>())

                override fun listRunJobs(
                    repo: String,
                    runId: Long,
                    attempt: Int,
                ) = Result.success(emptyList<WorkflowJobSummary>())

                override fun coreRateLimitRemaining() = Result.success(900)
            }

        val summaryFile = tempDir.resolve("summary.md")
        val env = mapOf("GITHUB_STEP_SUMMARY" to summaryFile.toString(), "GITHUB_ACTIONS" to "true")

        fun runExecute(
            apply: Boolean,
            out: StringWriter = StringWriter(),
        ): Int =
            MasterCachePruner.execute(
                repoArg = "Pilleo/mazewall",
                branch = "master",
                apply = apply,
                client = fakeClient,
                now = now,
                env = env,
                out = PrintWriter(out, true),
                err = PrintWriter(StringWriter(), true),
            )

        // 1. Active run aborts safely with zero deletions
        val out1 = StringWriter()
        assertEquals(0, runExecute(apply = true, out = out1))
        assertTrue(deletedIds.isEmpty())
        assertTrue("Skipping master cache pruning" in out1.toString())

        // 2. Dry-run performs zero deletions
        activeRuns = 0
        val out2 = StringWriter()
        assertEquals(0, runExecute(apply = false, out = out2))
        assertTrue(deletedIds.isEmpty())
        assertTrue("DRY-RUN" in out2.toString())

        // 3. Apply tolerates 404 AlreadyGone cleanly
        val out3 = StringWriter()
        assertEquals(0, runExecute(apply = true, out = out3))
        assertEquals(listOf(1L), deletedIds)
        assertTrue("APPLY" in Files.readString(summaryFile))

        // 4. Hard failure returns exit 1
        deleteResult = DeleteCacheResult.Failed("HTTP 403 forbidden")
        assertEquals(1, runExecute(apply = true))
    }
}
