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

        assertEquals(2, MasterCachePruner.opaqueMinKeep("gradle-build-cache-v2"))
        assertEquals(2, MasterCachePruner.opaqueMinKeep("gradle-transforms-v2"))
        assertEquals(2, MasterCachePruner.opaqueMinKeep("gradle-dependencies-v2"))
        assertEquals(2, MasterCachePruner.opaqueMinKeep("gradle-wrapper-zips-v2"))

        val gradleHome =
            MasterCachePruner.classifyMasterCacheKey(
                "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$sha40",
            )
        assertTrue(gradleHome is CacheFamily.Partitioned)
        assertEquals("Linux-X64|core-quality", (gradleHome as CacheFamily.Partitioned).bucketKey)
        assertEquals(2, gradleHome.maxBuckets)
        assertEquals(7L, gradleHome.deadBucketDays)

        val integrationsHome =
            MasterCachePruner.classifyMasterCacheKey(
                "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$sha40",
            )
        assertTrue(integrationsHome is CacheFamily.Partitioned)
        assertEquals("Linux-X64|integrations-and-consumers", (integrationsHome as CacheFamily.Partitioned).bucketKey)

        val readonlyHome =
            MasterCachePruner.classifyMasterCacheKey(
                "gradle-home-v2|Linux-X64|mutation-tests[b8a35c2f917259958c9abe8f2ff1b5ff]-$sha40",
            )
        assertTrue(readonlyHome is CacheFamily.Retired)
        assertEquals("gradle-home-v2-readonly", readonlyHome.familyName)

        val codeqlJavaKotlin = MasterCachePruner.classifyMasterCacheKey("codeql-trap-Linux-X64-java-kotlin-1234")
        assertTrue(codeqlJavaKotlin is CacheFamily.Partitioned)
        assertEquals("java-kotlin", (codeqlJavaKotlin as CacheFamily.Partitioned).bucketKey)
        assertEquals(1, codeqlJavaKotlin.keepPerBucket)
        assertEquals(4, codeqlJavaKotlin.maxBuckets)
        assertEquals(7L, codeqlJavaKotlin.deadBucketDays)

        val codeqlGo = MasterCachePruner.classifyMasterCacheKey("codeql-trap-go-5678")
        assertTrue(codeqlGo is CacheFamily.Partitioned)
        assertEquals("go", (codeqlGo as CacheFamily.Partitioned).bucketKey)
        assertEquals(1, codeqlGo.keepPerBucket)

        val codeqlUnknown = MasterCachePruner.classifyMasterCacheKey("codeql-trap-mystery-9999")
        assertTrue(codeqlUnknown is CacheFamily.Partitioned)
        assertEquals("unknown", (codeqlUnknown as CacheFamily.Partitioned).bucketKey)
        assertEquals(2, codeqlUnknown.keepPerBucket)

        val opaque = MasterCachePruner.classifyMasterCacheKey("gradle-build-cache-v2-7ecd939a4d9bef482411f40091abc698")
        assertTrue(opaque is CacheFamily.OpaqueGradleSubcache)
        assertEquals("gradle-build-cache-v2", opaque.familyName)

        assertTrue(MasterCachePruner.classifyMasterCacheKey("confined-dependencies-v5-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("confined-dependencies-v4-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("confined-cc-v1-Linux-X64-sha256:$hash64a-$k1-full-$hash64b") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("setup-go-Linux-x64-1.23") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("podman-runner-v2-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-ig-enricher-deps-v1-Linux-X64-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-ig-enricher-build-cache-v1-Linux-X64-$hash64a") is CacheFamily.SingleActive)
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
                // 3 separate gradle-home-v2 jobs + old superseded core-quality (grace window uses createdAt)
                entry(4L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 20, accessedHoursAgo = 10).copy(
                    lastAccessedAt = now.minusSeconds(5L * 60L), // recent restore-keys hit must not immunize old createdAt
                ),
                entry(5L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaGrace", 18_000_000L, createdHoursAgo = 5, accessedHoursAgo = 1).copy(
                    createdAt = now.minusSeconds(15L * 60L),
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
        assertTrue(byId.getValue(4L).delete) // old createdAt is deleted despite recent lastAccessedAt
        assertFalse(byId.getValue(5L).delete) // <30m createdAt grace window
        assertTrue(byId.getValue(5L).reason is PruneDecisionReason.SkipGraceWindow)
        assertFalse(byId.getValue(6L).delete)
        assertFalse(byId.getValue(7L).delete) // preserves integrations-and-consumers
        assertTrue(byId.getValue(8L).delete) // retires frozen read-only mutation-tests bucket
        assertTrue(byId.getValue(9L).delete) // lower id lost tie
        assertFalse(byId.getValue(10L).delete) // higher id won tie
        assertFalse(byId.getValue(11L).delete)
        assertFalse(12L in byId) // non-default ref untouched
        assertFalse(byId.getValue(13L).delete)
        assertEquals(listOf("unknown-v1-cache-key"), plan.unclassifiedKeys)
    }

    @Test
    fun `protects top-2 opaque subcaches, discrete kept-home creation windows, tiers, and 6_5 GB repo-wide HWM`() {
        val shaNew = "1".repeat(40)
        val caches =
            listOf(
                // Kept writer home created 30h ago -> protects ONLY sub-caches created in [30h30m, 29h55m].
                entry(10L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNew", 20_000_000L, createdHoursAgo = 30L, accessedHoursAgo = 2L),
            ) +
                (1L..5L).map { idx ->
                    entry(
                        id = idx,
                        key = "gradle-build-cache-v2-${idx.toString().padStart(32, 'a')}",
                        size = 2_000_000_000L,
                        createdHoursAgo = 50L + idx,
                        accessedHoursAgo = if (idx <= 2L) idx else 30L + idx * 5L, // id=1..2 top-2 (accessed 1h/2h ago); id=3..5 older than 24h and outside window
                    )
                } +
                entry(
                    id = 6L,
                    key = "gradle-build-cache-v2-${"6".padStart(32, 'a')}",
                    size = 500_000_000L,
                    createdHoursAgo = 4L,
                    accessedHoursAgo = 3L, // beyond top-2, < 24h, outside kept-home window -> eligible in stage-2 high-pressure
                ) +
                entry(
                    id = 7L,
                    key = "gradle-build-cache-v2-${"7".padStart(32, 'a')}",
                    size = 500_000_000L,
                    createdHoursAgo = 30L, // inside kept-home creation window [30h30m, 29h55m]
                    accessedHoursAgo = 30L,
                ) +
                listOf(
                    entry(8L, "gradle-dependencies-v2-${"8".padStart(32, 'b')}", 400_000_000L, createdHoursAgo = 60L, accessedHoursAgo = 40L),
                    entry(9L, "gradle-dependencies-v2-${"9".padStart(32, 'b')}", 400_000_000L, createdHoursAgo = 61L, accessedHoursAgo = 41L),
                    // Tier 3 older than Tier 1: still evicted AFTER Tier 1 under priority ordering!
                    entry(11L, "gradle-dependencies-v2-${"11".padStart(32, 'b')}", 400_000_000L, createdHoursAgo = 62L, accessedHoursAgo = 60L),
                    // PR-ref cache contributes to repo-wide total but is NEVER deleted.
                    entry(12L, "gradle-build-cache-v2-${"c".repeat(32)}", 1_000_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 1L, ref = "refs/pull/99/merge"),
                )
        // Repo total = 0.02 + 10.0 + 1.0 + 1.2 + 1.0 = 13.22 GB > 6.5 GB.
        // Stage 1 Tier 1 (oldest accessed first): id=5 (2.0 -> 11.22), id=4 (2.0 -> 9.22), id=3 (2.0 -> 7.22).
        // Stage 1 Tier 3: id=11 (0.4 -> 6.82).
        // Stage 2 Tier 1: id=6 (0.5 -> 6.32 <= 6.5).
        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(1L).delete) // top-2
        assertFalse(byId.getValue(2L).delete) // top-2
        assertTrue(byId.getValue(6L).delete) // stage-2 high-pressure orphan (4h old, outside kept-home window)
        assertFalse(byId.getValue(7L).delete) // within kept gradle-home-v2 creation window
        assertFalse(byId.getValue(8L).delete) // top-2 in gradle-dependencies-v2
        assertFalse(byId.getValue(9L).delete) // top-2 in gradle-dependencies-v2
        assertTrue(byId.getValue(11L).delete) // stage-1 Tier 3 evicted after Tier 1
        assertTrue(byId.getValue(5L).delete)
        assertTrue(byId.getValue(4L).delete)
        assertTrue(byId.getValue(3L).delete)
        assertFalse(12L in byId) // PR ref untouched

        // Confirm grace floor protects very recent (< 45m) orphans even above HWM.
        val recent =
            listOf(
                entry(20L, "gradle-build-cache-v2-${"2".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(20L * 60L),
                    lastAccessedAt = now.minusSeconds(10L * 60L),
                ),
                entry(21L, "gradle-build-cache-v2-${"3".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(25L * 60L),
                    lastAccessedAt = now.minusSeconds(15L * 60L),
                ),
                entry(22L, "gradle-build-cache-v2-${"4".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(30L * 60L),
                    lastAccessedAt = now.minusSeconds(20L * 60L),
                ),
            )
        val recentPlan = MasterCachePruner.planPrune(recent, "master", now)
        assertTrue(recentPlan.decisions.none { it.delete })
    }

    @Test
    fun `retired prefixes are deleted after createdAt grace window`() {
        val caches =
            listOf(
                entry(1L, "confined-dependencies-v4-${"a".repeat(64)}", 100_000_000L, createdHoursAgo = 2L, accessedHoursAgo = 0L).copy(
                    lastAccessedAt = now.minusSeconds(5L * 60L),
                ),
                entry(2L, "confined-cc-v1-Linux-X64-sha256:${"b".repeat(64)}-936071e43cbe311a-full-${"c".repeat(64)}", 50_000_000L, createdHoursAgo = 0L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(10L * 60L),
                    lastAccessedAt = now.minusSeconds(10L * 60L),
                ),
                entry(3L, "setup-go-Linux-x64-1.23", 40_000_000L, createdHoursAgo = 5L, accessedHoursAgo = 1L),
            )
        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertTrue(byId.getValue(1L).delete)
        assertFalse(byId.getValue(2L).delete)
        assertTrue(byId.getValue(2L).reason is PruneDecisionReason.SkipGraceWindow)
        assertTrue(byId.getValue(3L).delete)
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

    @Test
    fun `execute engages conservative burst-mode pruning when active runs overlap at least 8_5 GB cache`(
        @TempDir tempDir: Path,
    ) {
        val shaOld = "0".repeat(40)
        val shaMid = "1".repeat(40)
        val shaNew = "2".repeat(40)
        val k1 = "936071e43cbe311a"
        val h1 = "3".repeat(64)
        val h2 = "4".repeat(64)
        val bigCaches =
            listOf(
                entry(1L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaOld", 3_000_000_000L, createdHoursAgo = 3L, accessedHoursAgo = 2L),
                entry(2L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaMid", 3_000_000_000L, createdHoursAgo = 2L, accessedHoursAgo = 1L),
                entry(3L, "container-gradle-build-cache-v2-Linux-X64-$k1-$h1-$h2-$shaNew", 3_000_000_000L, createdHoursAgo = 0L, accessedHoursAgo = 0L),
            )
        val deletedIds = mutableListOf<Long>()
        val client =
            object : GitHubApiClient {
                override fun resolveDefaultRepo() = Result.success("Pilleo/mazewall")

                override fun listCaches(repo: String) = Result.success(bigCaches)

                override fun deleteCache(
                    repo: String,
                    id: Long,
                ): DeleteCacheResult {
                    deletedIds.add(id)
                    return DeleteCacheResult.Deleted
                }

                override fun countActiveRuns(
                    repo: String,
                    branch: String,
                ) = Result.success(1)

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
        val out = StringWriter()
        val exit =
            MasterCachePruner.execute(
                repoArg = "Pilleo/mazewall",
                branch = "master",
                apply = true,
                client = client,
                now = now,
                env = mapOf("GITHUB_STEP_SUMMARY" to tempDir.resolve("summary.md").toString()),
                out = PrintWriter(out, true),
                err = PrintWriter(StringWriter(), true),
            )
        assertEquals(0, exit)
        assertTrue("conservative burst-mode pruning" in out.toString())
        // keep+1 preserves id=3 and id=2; only id=1 (3h old > 60m grace) is deleted.
        assertEquals(listOf(1L), deletedIds)
    }
}
