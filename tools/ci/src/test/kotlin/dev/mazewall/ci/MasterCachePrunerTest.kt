package dev.mazewall.ci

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
                "container-gradle-build-cache-v3-Linux-X64-$hash64a-$hash64b-$sha40",
            )
        assertTrue(container is CacheFamily.Partitioned)
        assertEquals("Linux-X64", (container as CacheFamily.Partitioned).bucketKey)

        val confined =
            MasterCachePruner.classifyMasterCacheKey(
                "confined-task-outputs-v4-Linux-X64-sha256:$hash64a-$hash64b-$sha40",
            )
        assertTrue(confined is CacheFamily.Partitioned)
        assertEquals("Linux-X64-sha256:$hash64a", (confined as CacheFamily.Partitioned).bucketKey)

        assertTrue(
            MasterCachePruner.classifyMasterCacheKey(
                "container-gradle-build-cache-v2-Linux-X64-$k1-$hash64a-$hash64b-$sha40",
            ) is CacheFamily.Retired,
        )
        assertTrue(
            MasterCachePruner.classifyMasterCacheKey(
                "confined-task-outputs-v3-Linux-X64-sha256:$hash64a-$k1-$hash64b-$sha40",
            ) is CacheFamily.Retired,
        )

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
        assertTrue(MasterCachePruner.classifyMasterCacheKey("container-gradle-deps-v4-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("container-gradle-deps-v3-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("podman-runner-v3-$hash64a") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("podman-runner-v2-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("actionlint-v1-Linux-X64-v1.7.12") is CacheFamily.SingleActive)
        assertTrue(MasterCachePruner.isKnownMasterCachePrefix("actionlint-v1-Linux-X64-"))
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-agentless-deps-v1-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-build-cache-v3-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-ig-enricher-deps-v1-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-ig-enricher-build-cache-v1-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-jvm-enricher-build-cache-v1-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-ig-enricher-build-cache-v2-Linux-X64-$hash64a") is CacheFamily.Retired)
        assertTrue(MasterCachePruner.classifyMasterCacheKey("go-jvm-enricher-build-cache-v2-Linux-X64-$hash64a") is CacheFamily.SingleActive)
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
                // Container caches across 2 OS/arch buckets + superseded old SHA
                entry(1L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaOld", 400_000_000L, createdHoursAgo = 12, accessedHoursAgo = 8),
                entry(2L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaNew", 410_000_000L, createdHoursAgo = 3, accessedHoursAgo = 3),
                entry(3L, "container-gradle-build-cache-v3-Linux-ARM64-$h1-$h2-$shaNew", 405_000_000L, createdHoursAgo = 4, accessedHoursAgo = 4),
                // 3 separate gradle-home-v2 jobs + old superseded core-quality (grace window uses createdAt)
                entry(4L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 20, accessedHoursAgo = 10).copy(
                    lastAccessedAt = now.minusSeconds(5L * 60L), // recent restore-keys hit must not immunize old createdAt
                ),
                entry(5L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaGrace", 18_000_000L, createdHoursAgo = 5, accessedHoursAgo = 1).copy(
                    createdAt = now.minusSeconds(10L * 60L),
                    lastAccessedAt = now.minusSeconds(10L * 60L),
                ),
                entry(6L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNew", 18_000_000L, createdHoursAgo = 0, accessedHoursAgo = 0),
                entry(7L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 21_000_000L, createdHoursAgo = 15, accessedHoursAgo = 12),
                entry(8L, "gradle-home-v2|Linux-X64|mutation-tests[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOld", 18_000_000L, createdHoursAgo = 15, accessedHoursAgo = 12),
                // Confined outputs with tie on created_at broken by id + retired v3 key
                entry(9L, "confined-task-outputs-v4-Linux-X64-$img-$h1-$shaOld", 137_000_000L, createdHoursAgo = 10, accessedHoursAgo = 10),
                entry(10L, "confined-task-outputs-v4-Linux-X64-$img-$h1-$shaNew", 142_000_000L, createdHoursAgo = 10, accessedHoursAgo = 10),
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
        assertFalse(byId.getValue(5L).delete) // <15m createdAt grace window
        assertTrue(byId.getValue(5L).reason is PruneDecisionReason.SkipGraceWindow)
        assertFalse(byId.getValue(6L).delete)
        assertFalse(byId.getValue(7L).delete) // preserves integrations-and-consumers
        assertTrue(byId.getValue(8L).delete) // retires frozen read-only mutation-tests bucket
        assertTrue(byId.getValue(9L).delete) // lower id lost tie
        assertFalse(byId.getValue(10L).delete) // higher id won tie
        assertTrue(byId.getValue(11L).delete) // retired v3 key evicted after grace
        assertFalse(12L in byId) // non-default ref untouched
        assertFalse(byId.getValue(13L).delete)
        assertEquals(listOf("unknown-v1-cache-key"), plan.unclassifiedKeys)
    }

    @Test
    fun `protects kept-home creation windows toward minKeep, tiers, and 6_0 GB repo-wide HWM`() {
        val shaNew = "1".repeat(40)
        val caches =
            listOf(
                // Kept writer home created 30h ago -> protects ONLY sub-caches created in [30h03m, 29h59m].
                entry(10L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNew", 20_000_000L, createdHoursAgo = 30L, accessedHoursAgo = 2L),
            ) +
                (1L..5L).map { idx ->
                    entry(
                        id = idx,
                        key = "gradle-build-cache-v2-${idx.toString().padStart(32, 'a')}",
                        size = 2_000_000_000L,
                        createdHoursAgo = 50L + idx,
                        accessedHoursAgo = if (idx == 1L) 1L else 30L + idx * 5L,
                    )
                } +
                entry(
                    id = 6L,
                    key = "gradle-build-cache-v2-${"6".padStart(32, 'a')}",
                    size = 500_000_000L,
                    createdHoursAgo = 4L,
                    accessedHoursAgo = 3L, // beyond minKeep, < 24h, outside kept-home window -> eligible in stage-2 high-pressure
                ) +
                entry(
                    id = 7L,
                    key = "gradle-build-cache-v2-${"7".padStart(32, 'a')}",
                    size = 2_000_000_000L,
                    createdHoursAgo = 30L, // inside kept-home creation window [30h03m, 29h59m] -> counts as 1 of minKeep=2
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
        // Repo total = 0.02 + 10.0 + 0.5 + 2.0 + 1.2 + 1.0 = 14.72 GB > 6.0 GB.
        // Protected in gradle-build-cache-v2: id=7 (kept-home window) + id=1 (remaining 1 top-reused slot) = 2 entries.
        // Stage 1 Tier 1 (oldest accessed first): id=5 (2.0 -> 12.72), id=4 (2.0 -> 10.72), id=3 (2.0 -> 8.72), id=2 (2.0 -> 6.72).
        // Stage 1 Tier 3: id=11 (0.4 -> 6.32).
        // Stage 2 Tier 1: id=6 (0.5 -> 5.82 <= 6.0).
        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(1L).delete) // top reused slot
        assertTrue(byId.getValue(2L).delete) // displaced because id=7 counted toward minKeep=2
        assertTrue(byId.getValue(6L).delete) // stage-2 high-pressure orphan (4h old, outside kept-home window)
        assertFalse(byId.getValue(7L).delete) // within kept gradle-home-v2 creation window
        assertFalse(byId.getValue(8L).delete) // top-2 in gradle-dependencies-v2
        assertFalse(byId.getValue(9L).delete) // top-2 in gradle-dependencies-v2
        assertTrue(byId.getValue(11L).delete) // stage-1 Tier 3 evicted after Tier 1
        assertTrue(byId.getValue(5L).delete)
        assertTrue(byId.getValue(4L).delete)
        assertTrue(byId.getValue(3L).delete)
        assertFalse(12L in byId) // PR ref untouched

        // Confirm grace floor uses createdAt (< 15m protected; >= 15m old evicted even when recently accessed).
        val recent =
            listOf(
                entry(20L, "gradle-build-cache-v2-${"2".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(5L * 60L),
                    lastAccessedAt = now.minusSeconds(5L * 60L),
                ),
                entry(21L, "gradle-build-cache-v2-${"3".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(8L * 60L),
                    lastAccessedAt = now.minusSeconds(8L * 60L),
                ),
                entry(22L, "gradle-build-cache-v2-${"4".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(12L * 60L),
                    lastAccessedAt = now.minusSeconds(12L * 60L),
                ),
                entry(23L, "gradle-build-cache-v2-${"5".repeat(32)}", 2_500_000_000L, createdHoursAgo = 1L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(25L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L), // restored recently, but > 15m createdAt
                ),
            )
        val recentPlan = MasterCachePruner.planPrune(recent, "master", now)
        val recentById = recentPlan.decisions.associateBy { it.entry.id }
        // top-2 by lastAccessedAt are id=23 (2m) and id=20 (5m); id=21 (8m) and id=22 (12m) are < 15m createdAt grace.
        assertFalse(recentById.getValue(20L).delete)
        assertFalse(recentById.getValue(21L).delete)
        assertFalse(recentById.getValue(22L).delete)
        assertFalse(recentById.getValue(23L).delete)

        // When 2 newer entries already occupy top-2, a 25m-old entry refreshed 4m ago is NOT immunized by lastAccessedAt.
        val refreshedOrphan =
            listOf(
                entry(30L, "gradle-build-cache-v2-${"6".repeat(32)}", 2_500_000_000L, createdHoursAgo = 0L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(1L * 60L),
                    lastAccessedAt = now.minusSeconds(1L * 60L),
                ),
                entry(31L, "gradle-build-cache-v2-${"7".repeat(32)}", 2_500_000_000L, createdHoursAgo = 0L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                entry(32L, "gradle-build-cache-v2-${"8".repeat(32)}", 2_500_000_000L, createdHoursAgo = 0L, accessedHoursAgo = 0L).copy(
                    createdAt = now.minusSeconds(25L * 60L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
            )
        val refreshedPlan = MasterCachePruner.planPrune(refreshedOrphan, "master", now)
        val refreshedById = refreshedPlan.decisions.associateBy { it.entry.id }
        assertFalse(refreshedById.getValue(30L).delete)
        assertFalse(refreshedById.getValue(31L).delete)
        assertTrue(refreshedById.getValue(32L).delete)
    }

    @Test
    fun `skipGraceWindow homes never cast protection windows and replaced writer subcaches lose to reused ones`() {
        val shaNewest = "a".repeat(40)
        val shaPrev = "b".repeat(40)
        val shaOlder = "c".repeat(40)
        val caches =
            listOf(
                // Two KeepLatest writer homes
                entry(1L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(4L * 60L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
                entry(2L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                // Superseded core-quality home still inside 15m SkipGraceWindow (14m old) -> MUST NOT cast a [-3m,+1m] window!
                entry(3L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaPrev", 25_000_000L).copy(
                    createdAt = now.minusSeconds(14L * 60L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
                // Superseded integrations home (20m old, deleted)
                entry(4L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaPrev", 25_000_000L).copy(
                    createdAt = now.minusSeconds(20L * 60L),
                    lastAccessedAt = now.minusSeconds(3L * 60L),
                ),
                // Superseded core-quality home (35m old, deleted) where core-quality's reused transforms originated
                entry(5L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaOlder", 25_000_000L).copy(
                    createdAt = now.minusSeconds(35L * 60L),
                    lastAccessedAt = now.minusSeconds(20L * 60L),
                ),
                // Opaque build-cache: both KeepLatest writers produced fresh entries (within [-3m,+1m]);
                // superseded integrations entry had newer lastAccessedAt (3m) than core-quality's new entry (4m),
                // yet must STILL be evicted because the 2 KeepLatest windows satisfy minKeep=2.
                entry(10L, "gradle-build-cache-v2-${"1".repeat(32)}", 3_000_000_000L).copy(
                    createdAt = now.minusSeconds(4L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(4L * 60L + 5L),
                ),
                entry(11L, "gradle-build-cache-v2-${"2".repeat(32)}", 3_000_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(2L * 60L + 5L),
                ),
                entry(12L, "gradle-build-cache-v2-${"3".repeat(32)}", 2_000_000_000L).copy(
                    createdAt = now.minusSeconds(20L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(3L * 60L),
                ),
                // An older build-cache created 16m ago falls inside SkipGraceWindow home #3's [-3m,+1m] window ([17m, 13m])
                // yet is outside 15m createdAt grace -> must be evicted because SkipGraceWindow homes never cast windows.
                entry(13L, "gradle-build-cache-v2-${"4".repeat(32)}", 1_500_000_000L).copy(
                    createdAt = now.minusSeconds(16L * 60L),
                    lastAccessedAt = now.minusSeconds(16L * 60L),
                ),
                // Opaque transforms: only integrations wrote a fresh entry (id=20); core-quality reused id=22 (35m old,
                // accessed 4m ago). Integrations' superseded id=21 (20m old, accessed 3m ago) is from a replaced bucket
                // and must lose the remaining minKeep=1 slot to core-quality's reused id=22.
                entry(20L, "gradle-transforms-v2-${"1".repeat(32)}", 200_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(2L * 60L + 3L),
                ),
                entry(21L, "gradle-transforms-v2-${"2".repeat(32)}", 200_000_000L).copy(
                    createdAt = now.minusSeconds(20L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(3L * 60L),
                ),
                entry(22L, "gradle-transforms-v2-${"3".repeat(32)}", 185_000_000L).copy(
                    createdAt = now.minusSeconds(35L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
            )

        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(3L).delete)
        assertTrue(byId.getValue(3L).reason is PruneDecisionReason.SkipGraceWindow)
        assertFalse(byId.getValue(10L).delete) // core-quality fresh build-cache
        assertFalse(byId.getValue(11L).delete) // integrations fresh build-cache
        assertTrue(byId.getValue(12L).delete) // superseded integrations build-cache no longer steals 3rd slot
        assertTrue(byId.getValue(13L).delete) // SkipGraceWindow home #3 did not protect >15m build-cache
        assertFalse(byId.getValue(20L).delete) // integrations fresh transforms
        assertTrue(byId.getValue(21L).delete) // superseded integrations transforms deprioritized
        assertFalse(byId.getValue(22L).delete) // core-quality reused transforms preserved
    }

    @Test
    fun `unreplaced superseded homes do not penalize live reused opaque subcaches against stale orphans`() {
        val shaNewest = "a".repeat(40)
        val shaPrev = "b".repeat(40)
        val caches =
            listOf(
                // Neither writer produced a fresh gradle-dependencies-v2 on the newest push (matchedKeptBuckets is empty).
                entry(1L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(4L * 60L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
                entry(2L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                // Superseded core-quality home (25m old) is still present in caches list.
                entry(3L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaPrev", 25_000_000L).copy(
                    createdAt = now.minusSeconds(25L * 60L),
                    lastAccessedAt = now.minusSeconds(25L * 60L),
                ),
                // Live reused dependencies cache created inside superseded home #3's window (accessed 2m ago).
                entry(10L, "gradle-dependencies-v2-${"1".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(25L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                // Second live reused dependencies cache (accessed 3m ago).
                entry(11L, "gradle-dependencies-v2-${"2".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(40L * 60L),
                    lastAccessedAt = now.minusSeconds(3L * 60L),
                ),
                // Ancient dead dependencies cache (72h old, its originating home was deleted days ago).
                entry(12L, "gradle-dependencies-v2-${"3".repeat(32)}", 2_500_000_000L, createdHoursAgo = 72L, accessedHoursAgo = 72L),
            )

        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(10L).delete) // live reused cache beats 72h dead orphan
        assertFalse(byId.getValue(11L).delete) // second live reused cache preserved
        assertTrue(byId.getValue(12L).delete) // 72h dead orphan evicted
    }

    @Test
    fun `overlapping kept and superseded home windows attribute subcaches only to the nearest writer bucket`() {
        val shaNewest = "a".repeat(40)
        val shaPrev = "b".repeat(40)
        val caches =
            listOf(
                // Two KeepLatest homes 2m apart: [-3m,+1m] windows overlap on [now-5m, now-3m].
                entry(1L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(4L * 60L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
                entry(2L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                // Two superseded homes 2m apart: [-3m,+1m] windows overlap on [now-23m, now-21m].
                entry(3L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaPrev", 25_000_000L).copy(
                    createdAt = now.minusSeconds(20L * 60L),
                    lastAccessedAt = now.minusSeconds(20L * 60L),
                ),
                entry(4L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaPrev", 25_000_000L).copy(
                    createdAt = now.minusSeconds(22L * 60L),
                    lastAccessedAt = now.minusSeconds(22L * 60L),
                ),
                // Fresh transforms written by core-quality at now-4m03s: inside BOTH kept windows, nearest to core-quality.
                // Must mark ONLY core-quality as replaced, NOT integrations-and-consumers.
                entry(10L, "gradle-transforms-v2-${"1".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(4L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(4L * 60L + 3L),
                ),
                // Superseded core-quality transforms (created at now-20m03s, nearest superseded home #3) with newer lastAccessedAt (1m30s).
                entry(11L, "gradle-transforms-v2-${"2".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(20L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(90L),
                ),
                // Live reused integrations transforms (created at now-22m03s: inside BOTH superseded home #3 and #4 windows,
                // nearest to integrations home #4, accessed 2m ago). Must NOT be falsely attributed to replaced core-quality home #3.
                entry(12L, "gradle-transforms-v2-${"3".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(22L * 60L + 3L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
            )

        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertFalse(byId.getValue(10L).delete) // core-quality fresh transforms
        assertTrue(byId.getValue(11L).delete) // superseded core-quality transforms deprioritized and evicted
        assertFalse(byId.getValue(12L).delete) // integrations reused transforms kept despite overlapping superseded home #3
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
                entry(1L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaOld", 400_000_000L),
                entry(2L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaNew", 400_000_000L, createdHoursAgo = 1, accessedHoursAgo = 1),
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
                    excludeRunId: Long?,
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
    fun `execute engages burst-mode pruning when active runs overlap at least 6_0 GB cache`(
        @TempDir tempDir: Path,
    ) {
        val shaOld = "0".repeat(40)
        val shaNew = "2".repeat(40)
        val k1 = "936071e43cbe311a"
        val k2 = "ad071e56a42ddf8c"
        val h1 = "3".repeat(64)
        val h2 = "4".repeat(64)
        // Total = 8.0 GB (>= 6.0 GB HWM, < 8.5 GB WARN): engages burst-mode with 20m createdAt grace and extraKeep=0.
        // Bucket k1 has idx=1 at 25m createdAt (accessed 5m ago) -> deleted, proving extraKeep=0 and createdAt gating.
        // Bucket k2 has idx=1 at 10m createdAt -> spared by 20m burst grace.
        val bigCaches =
            listOf(
                entry(1L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaOld", 2_000_000_000L).copy(
                    createdAt = now.minusSeconds(25L * 60L),
                    lastAccessedAt = now.minusSeconds(5L * 60L),
                ),
                entry(2L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaNew", 2_000_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                entry(3L, "container-gradle-build-cache-v3-Linux-ARM64-$h1-$h2-$shaOld", 2_000_000_000L).copy(
                    createdAt = now.minusSeconds(10L * 60L),
                    lastAccessedAt = now.minusSeconds(10L * 60L),
                ),
                entry(4L, "container-gradle-build-cache-v3-Linux-ARM64-$h1-$h2-$shaNew", 2_000_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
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
                    excludeRunId: Long?,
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
        assertTrue("engaging burst-mode pruning (20m createdAt grace)" in out.toString())
        // id=2 and id=4 are newest per bucket (KeepLatest); id=3 is 10m old (< 20m burst grace); id=1 (idx=1 in k1, 25m old) is deleted with extraKeep=0.
        assertEquals(listOf(1L), deletedIds)
    }

    @Test
    fun `execute uses 3m idle grace when no active runs exist and passes GITHUB_RUN_ID`() {
        val shaOld = "0".repeat(40)
        val shaNew = "1".repeat(40)
        val k1 = "936071e43cbe311a"
        val h1 = "3".repeat(64)
        val h2 = "4".repeat(64)
        val caches =
            listOf(
                entry(1L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaOld", 400_000_000L).copy(
                    createdAt = now.minusSeconds(5L * 60L),
                    lastAccessedAt = now.minusSeconds(5L * 60L),
                ),
                entry(2L, "container-gradle-build-cache-v3-Linux-X64-$h1-$h2-$shaNew", 400_000_000L).copy(
                    createdAt = now.minusSeconds(1L * 60L),
                    lastAccessedAt = now.minusSeconds(1L * 60L),
                ),
                // 3 opaque gradle-build-cache-v2 entries (total > 6.0 GB): two fresh (1m/2m) fill minKeep=2,
                // while the 8m-old orphan is evicted in stage-2 under IDLE_MIN_AGE_MINUTES = 3L.
                entry(10L, "gradle-build-cache-v2-${"1".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(1L * 60L),
                    lastAccessedAt = now.minusSeconds(1L * 60L),
                ),
                entry(11L, "gradle-build-cache-v2-${"2".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(2L * 60L),
                    lastAccessedAt = now.minusSeconds(2L * 60L),
                ),
                entry(12L, "gradle-build-cache-v2-${"3".repeat(32)}", 2_500_000_000L).copy(
                    createdAt = now.minusSeconds(8L * 60L),
                    lastAccessedAt = now.minusSeconds(8L * 60L),
                ),
            )
        var capturedExcludeRunId: Long? = null
        val deletedIds = mutableListOf<Long>()
        val client =
            object : GitHubApiClient {
                override fun resolveDefaultRepo() = Result.success("Pilleo/mazewall")

                override fun listCaches(repo: String) = Result.success(caches)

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
                    excludeRunId: Long?,
                ): Result<Int> {
                    capturedExcludeRunId = excludeRunId
                    return Result.success(0)
                }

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
        val exit =
            MasterCachePruner.execute(
                repoArg = "Pilleo/mazewall",
                branch = "master",
                apply = true,
                client = client,
                now = now,
                env = mapOf("GITHUB_RUN_ID" to "777"),
                out = PrintWriter(StringWriter(), true),
                err = PrintWriter(StringWriter(), true),
            )
        assertEquals(0, exit)
        assertEquals(777L, capturedExcludeRunId)
        assertEquals(listOf(1L, 12L), deletedIds.sorted())
    }

    @Test
    fun `caps single-entry opaque subcaches to one closest entry per kept home window while preserving multi-jar families`() {
        val shaNewest = "a".repeat(40)
        val caches =
            listOf(
                // Two kept writer homes created 30s apart, >15m old.
                entry(1L, "gradle-home-v2|Linux-X64|core-quality[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L),
                    lastAccessedAt = now.minusSeconds(5L * 60L),
                ),
                entry(2L, "gradle-home-v2|Linux-X64|integrations-and-consumers[b8a35c2f917259958c9abe8f2ff1b5ff]-$shaNewest", 25_000_000L).copy(
                    createdAt = now.minusSeconds(29L * 60L + 30L),
                    lastAccessedAt = now.minusSeconds(4L * 60L),
                ),
                // 4 gradle-build-cache-v2 entries ALL inside [-3m, +1m] of the kept windows (two back-to-back merges 2m apart).
                entry(10L, "gradle-build-cache-v2-${"1".repeat(32)}", 1_800_000_000L).copy(
                    createdAt = now.minusSeconds(32L * 60L),
                    lastAccessedAt = now.minusSeconds(32L * 60L),
                ),
                entry(11L, "gradle-build-cache-v2-${"2".repeat(32)}", 1_800_000_000L).copy(
                    createdAt = now.minusSeconds(31L * 60L + 30L),
                    lastAccessedAt = now.minusSeconds(31L * 60L + 30L),
                ),
                entry(12L, "gradle-build-cache-v2-${"3".repeat(32)}", 1_800_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(30L * 60L + 5L),
                ),
                entry(13L, "gradle-build-cache-v2-${"4".repeat(32)}", 1_800_000_000L).copy(
                    createdAt = now.minusSeconds(29L * 60L + 35L),
                    lastAccessedAt = now.minusSeconds(29L * 60L + 35L),
                ),
                // 4 gradle-transforms-v2 entries with the same timing pattern.
                entry(20L, "gradle-transforms-v2-${"1".repeat(32)}", 900_000_000L).copy(
                    createdAt = now.minusSeconds(32L * 60L),
                    lastAccessedAt = now.minusSeconds(32L * 60L),
                ),
                entry(21L, "gradle-transforms-v2-${"2".repeat(32)}", 900_000_000L).copy(
                    createdAt = now.minusSeconds(31L * 60L + 30L),
                    lastAccessedAt = now.minusSeconds(31L * 60L + 30L),
                ),
                entry(22L, "gradle-transforms-v2-${"3".repeat(32)}", 900_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(30L * 60L + 5L),
                ),
                entry(23L, "gradle-transforms-v2-${"4".repeat(32)}", 900_000_000L).copy(
                    createdAt = now.minusSeconds(29L * 60L + 35L),
                    lastAccessedAt = now.minusSeconds(29L * 60L + 35L),
                ),
                // 3 gradle-generated-gradle-jars-v2 entries ALL inside the kept core-quality window (multi-jar family).
                entry(30L, "gradle-generated-gradle-jars-v2-${"1".repeat(32)}", 100_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L + 10L),
                    lastAccessedAt = now.minusSeconds(30L * 60L + 10L),
                ),
                entry(31L, "gradle-generated-gradle-jars-v2-${"2".repeat(32)}", 100_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L + 8L),
                    lastAccessedAt = now.minusSeconds(30L * 60L + 8L),
                ),
                entry(32L, "gradle-generated-gradle-jars-v2-${"3".repeat(32)}", 100_000_000L).copy(
                    createdAt = now.minusSeconds(30L * 60L + 5L),
                    lastAccessedAt = now.minusSeconds(30L * 60L + 5L),
                ),
            )

        // Total = 11.15 GB > 6.0 GB HWM; kept total = 5.75 GB <= 6.0 GB.
        // Only the 2 closest entries in build-cache (12, 13) and transforms (22, 23) stay protected;
        // older merge duplicates (10, 11, 20, 21) are evicted. All 3 multi-jar entries (30, 31, 32) stay protected.
        val plan = MasterCachePruner.planPrune(caches, "master", now)
        val byId = plan.decisions.associateBy { it.entry.id }
        assertTrue(byId.getValue(10L).delete)
        assertTrue(byId.getValue(11L).delete)
        assertFalse(byId.getValue(12L).delete)
        assertFalse(byId.getValue(13L).delete)
        assertTrue(byId.getValue(20L).delete)
        assertTrue(byId.getValue(21L).delete)
        assertFalse(byId.getValue(22L).delete)
        assertFalse(byId.getValue(23L).delete)
        assertFalse(byId.getValue(30L).delete)
        assertFalse(byId.getValue(31L).delete)
        assertFalse(byId.getValue(32L).delete)
    }
}
