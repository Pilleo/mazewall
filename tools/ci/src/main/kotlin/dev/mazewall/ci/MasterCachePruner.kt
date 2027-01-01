package dev.mazewall.ci

import java.io.IOException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.time.Instant

internal sealed interface CacheFamily {
    val familyName: String

    data class Partitioned(
        override val familyName: String,
        val bucketKey: String,
        val keepPerBucket: Int,
        val maxBuckets: Int?,
        val deadBucketDays: Long?,
    ) : CacheFamily

    data class SingleActive(
        override val familyName: String,
        val keepCount: Int = 1,
    ) : CacheFamily

    data class OpaqueGradleSubcache(
        override val familyName: String,
    ) : CacheFamily

    data class Retired(
        override val familyName: String,
    ) : CacheFamily

    data class Unclassified(
        override val familyName: String = "unclassified",
    ) : CacheFamily
}

internal sealed interface PruneDecisionReason {
    data class KeepLatest(
        val detail: String,
    ) : PruneDecisionReason

    data class DeleteSuperseded(
        val detail: String,
    ) : PruneDecisionReason

    data class SkipGraceWindow(
        val detail: String,
    ) : PruneDecisionReason

    data class UnclassifiedKey(
        val detail: String,
    ) : PruneDecisionReason
}

internal data class CacheDecision(
    val entry: ActionsCacheEntry,
    val family: CacheFamily,
    val delete: Boolean,
    val reason: PruneDecisionReason,
)

internal data class PrefixSummary(
    val familyName: String,
    val totalCount: Int,
    val totalBytes: Long,
    val deleteCount: Int,
    val deleteBytes: Long,
)

internal data class PrunePlan(
    val defaultBranch: String,
    val decisions: List<CacheDecision>,
    val totalRepoBytesBefore: Long,
    val totalDefaultBranchBytesBefore: Long,
    val nonDefaultRefCount: Int,
    val nonDefaultRefBytes: Long,
    val reclaimableBytes: Long,
    val projectedRepoBytesAfter: Long,
    val summaryByFamily: List<PrefixSummary>,
    val unclassifiedKeys: List<String>,
)

internal object MasterCachePruner {
    const val DEFAULT_MIN_AGE_MINUTES = 15L
    const val IDLE_MIN_AGE_MINUTES = 3L
    const val HIGH_WATER_MARK_BYTES = 6_000_000_000L
    const val WARN_THRESHOLD_BYTES = 8_500_000_000L
    const val OPAQUE_MIN_AGE_HOURS = 24L
    const val OPAQUE_HIGH_PRESSURE_GRACE_MINUTES = 15L
    const val BURST_EMERGENCY_MIN_AGE_MINUTES = 20L
    const val KEPT_HOME_BEFORE_MINUTES = 3L
    const val KEPT_HOME_AFTER_MINUTES = 1L
    internal val WRITER_GRADLE_HOME_JOBS: Set<String> = setOf("core-quality", "integrations-and-consumers")
    private val SINGLE_ENTRY_PER_HOME_FAMILIES: Set<String> =
        setOf(
            "gradle-build-cache-v2",
            "gradle-transforms-v2",
            "gradle-dependencies-v2",
            "gradle-wrapper-zips-v2",
        )

    private val CONTAINER_BUILD_CACHE_RE =
        Regex("""^container-gradle-build-cache-v3-([^-]+)-([^-]+)-[0-9a-f]+-[0-9a-f]+-[0-9a-f]{40}$""")
    private val CONFINED_TASK_OUTPUTS_RE =
        Regex("""^confined-task-outputs-v4-([^-]+)-([^-]+)-(sha256:[0-9a-f]{64})-[0-9a-f]+-[0-9a-f]{40}$""")
    private val GRADLE_HOME_RE =
        Regex("""^gradle-home-v2\|([^|]+)\|([^\[]+)\[[0-9a-f]+]-[0-9a-f]{40}$""")
    private val CODEQL_TRAP_RE =
        Regex("""^codeql-trap-(.*)$""")
    private val CODEQL_LANGUAGE_TOKENS = listOf("java-kotlin", "java", "cpp", "go")
    private val OPAQUE_GRADLE_RE =
        Regex("""^(gradle-(?:build-cache|transforms|dependencies|generated-gradle-jars|instrumented-jars|kotlin-dsl|groovy-dsl|wrapper-zips)-v2)-[0-9a-f]{32}$""")

    private val SINGLE_ACTIVE_PREFIXES = listOf(
        "container-gradle-deps-v4-",
        "confined-dependencies-v5-",
        "podman-runner-v3-",
        "confined-image-v1-",
        "mazewall-ci-v1-",
        "native-ccache-v2-",
        "actionlint-v1-",
        "govulncheck-v1-",
        "go-jvm-enricher-deps-v1-",
        "go-jvm-enricher-build-cache-v2-",
    )

    private val RETIRED_PREFIXES = listOf(
        "container-gradle-deps-v3-",
        "podman-runner-v2-",
        "confined-dependencies-v4-",
        "confined-cc-v1-",
        "setup-go-",
        "container-gradle-build-cache-v2-",
        "confined-task-outputs-v3-",
        "go-agentless-deps-v1-",
        "go-build-cache-v3-",
        "go-jvm-enricher-build-cache-v1-",
        "go-ig-enricher-deps-v1-",
        "go-ig-enricher-build-cache-v1-",
        "go-ig-enricher-build-cache-v2-",
    )

    internal fun opaqueMinKeep(
        @Suppress("UNUSED_PARAMETER") familyName: String,
    ): Int = WRITER_GRADLE_HOME_JOBS.size

    internal fun opaqueEvictionTier(familyName: String): Int =
        when (familyName) {
            "gradle-build-cache-v2", "gradle-transforms-v2", "gradle-instrumented-jars-v2" -> 1
            "gradle-kotlin-dsl-v2", "gradle-groovy-dsl-v2" -> 2
            else -> 3
        }

    internal fun isKnownMasterCachePrefix(prefix: String): Boolean {
        val sample = "${prefix}0000000000000000000000000000000000000000"
        return SINGLE_ACTIVE_PREFIXES.any { prefix.startsWith(it) } ||
            prefix.startsWith("container-gradle-build-cache-v3-") ||
            prefix.startsWith("confined-task-outputs-v4-") ||
            prefix.startsWith("gradle-home-v2|") ||
            prefix.startsWith("codeql-trap-") ||
            classifyMasterCacheKey(sample) !is CacheFamily.Unclassified
    }

    private data class HomeWindow(
        val bucketKey: String,
        val homeCreatedAt: Instant,
        val start: Instant,
        val end: Instant,
    ) {
        fun contains(instant: Instant): Boolean = !instant.isBefore(start) && !instant.isAfter(end)
    }

    private val ENTRY_RECENCY_DESC: Comparator<ActionsCacheEntry> =
        compareByDescending<ActionsCacheEntry> { it.createdAt }
            .thenByDescending { it.id }

    private val OPAQUE_RECENCY_DESC: Comparator<ActionsCacheEntry> =
        compareByDescending<ActionsCacheEntry> { it.lastAccessedAt }
            .thenByDescending { it.createdAt }
            .thenByDescending { it.id }

    fun classifyMasterCacheKey(key: String): CacheFamily {
        CONTAINER_BUILD_CACHE_RE.matchEntire(key)?.let { m ->
            val (os, arch) = m.destructured
            return CacheFamily.Partitioned(
                familyName = "container-gradle-build-cache-v3",
                bucketKey = "$os-$arch",
                keepPerBucket = 1,
                maxBuckets = 2,
                deadBucketDays = 7L,
            )
        }
        CONFINED_TASK_OUTPUTS_RE.matchEntire(key)?.let { m ->
            val (os, arch, imageId) = m.destructured
            return CacheFamily.Partitioned(
                familyName = "confined-task-outputs-v4",
                bucketKey = "$os-$arch-$imageId",
                keepPerBucket = 1,
                maxBuckets = 1,
                deadBucketDays = 7L,
            )
        }
        GRADLE_HOME_RE.matchEntire(key)?.let { m ->
            val (osArch, job) = m.destructured
            if (job !in WRITER_GRADLE_HOME_JOBS) {
                return CacheFamily.Retired(familyName = "gradle-home-v2-readonly")
            }
            return CacheFamily.Partitioned(
                familyName = "gradle-home-v2",
                bucketKey = "$osArch|$job",
                keepPerBucket = 1,
                maxBuckets = WRITER_GRADLE_HOME_JOBS.size,
                deadBucketDays = 7L,
            )
        }
        CODEQL_TRAP_RE.matchEntire(key)?.let { m ->
            val suffix = m.groupValues[1]
            val language =
                CODEQL_LANGUAGE_TOKENS.firstOrNull { token ->
                    Regex("""(^|[-_])${Regex.escape(token)}([-_]|$)""").containsMatchIn(suffix)
                } ?: "unknown"
            return CacheFamily.Partitioned(
                familyName = "codeql-trap",
                bucketKey = language,
                keepPerBucket = if (language == "unknown") 2 else 1,
                maxBuckets = 4,
                deadBucketDays = 7L,
            )
        }
        OPAQUE_GRADLE_RE.matchEntire(key)?.let { m ->
            return CacheFamily.OpaqueGradleSubcache(familyName = m.groupValues[1])
        }
        for (prefix in RETIRED_PREFIXES) {
            if (key.startsWith(prefix)) {
                return CacheFamily.Retired(familyName = prefix.removeSuffix("-"))
            }
        }
        for (prefix in SINGLE_ACTIVE_PREFIXES) {
            if (key.startsWith(prefix)) {
                return CacheFamily.SingleActive(familyName = prefix.removeSuffix("-"))
            }
        }
        return CacheFamily.Unclassified()
    }

    fun planPrune(
        caches: List<ActionsCacheEntry>,
        defaultBranch: String,
        now: Instant,
        minAgeMinutes: Long = DEFAULT_MIN_AGE_MINUTES,
        highWaterMarkBytes: Long = HIGH_WATER_MARK_BYTES,
        burstMode: Boolean = false,
    ): PrunePlan {
        val defaultRef = "refs/heads/$defaultBranch"
        val defaultCaches = caches.filter { it.ref == defaultRef }
        val nonDefaultCaches = caches.filter { it.ref != defaultRef }
        val totalRepoBytesBefore = caches.sumOf { it.sizeInBytes }
        val totalDefaultBytesBefore = defaultCaches.sumOf { it.sizeInBytes }
        val nonDefaultBytes = nonDefaultCaches.sumOf { it.sizeInBytes }
        val effectiveMinAgeMinutes = if (burstMode) maxOf(minAgeMinutes, BURST_EMERGENCY_MIN_AGE_MINUTES) else minAgeMinutes

        val classified = defaultCaches.map { it to classifyMasterCacheKey(it.key) }
        val decisions = mutableListOf<CacheDecision>()

        decisions.addAll(evaluateUnclassified(classified))
        decisions.addAll(evaluateRetired(classified, now, effectiveMinAgeMinutes))
        decisions.addAll(evaluateSingleActive(classified, now, effectiveMinAgeMinutes))
        decisions.addAll(evaluatePartitioned(classified, now, effectiveMinAgeMinutes))

        val explicitReclaimable = decisions.filter { it.delete }.sumOf { it.entry.sizeInBytes }
        val repoBytesAfterExplicit = (totalRepoBytesBefore - explicitReclaimable).coerceAtLeast(0L)
        val keptHomeWindows: List<HomeWindow> =
            decisions
                .asSequence()
                .filter { it.family.familyName == "gradle-home-v2" && it.reason is PruneDecisionReason.KeepLatest }
                .map { decision ->
                    HomeWindow(
                        bucketKey = (decision.family as? CacheFamily.Partitioned)?.bucketKey.orEmpty(),
                        homeCreatedAt = decision.entry.createdAt,
                        start = decision.entry.createdAt.minus(Duration.ofMinutes(KEPT_HOME_BEFORE_MINUTES)),
                        end = decision.entry.createdAt.plus(Duration.ofMinutes(KEPT_HOME_AFTER_MINUTES)),
                    )
                }.toList()
        val supersededHomeWindows: List<HomeWindow> =
            decisions
                .asSequence()
                .filter { it.family.familyName == "gradle-home-v2" && it.reason !is PruneDecisionReason.KeepLatest }
                .map { decision ->
                    HomeWindow(
                        bucketKey = (decision.family as? CacheFamily.Partitioned)?.bucketKey.orEmpty(),
                        homeCreatedAt = decision.entry.createdAt,
                        start = decision.entry.createdAt.minus(Duration.ofMinutes(KEPT_HOME_BEFORE_MINUTES)),
                        end = decision.entry.createdAt.plus(Duration.ofMinutes(KEPT_HOME_AFTER_MINUTES)),
                    )
                }.toList()

        decisions.addAll(
            evaluateOpaqueGradleSubcaches(
                classified = classified,
                now = now,
                repoBytesAfterExplicit = repoBytesAfterExplicit,
                highWaterMarkBytes = highWaterMarkBytes,
                keptHomeWindows = keptHomeWindows,
                supersededHomeWindows = supersededHomeWindows,
                highPressureGraceMinutes = effectiveMinAgeMinutes,
            ),
        )

        val reclaimableBytes = decisions.filter { it.delete }.sumOf { it.entry.sizeInBytes }
        val projectedAfter = (totalRepoBytesBefore - reclaimableBytes).coerceAtLeast(0L)
        val summaryByPrefix = buildFamilySummary(decisions)
        val unclassifiedKeys = decisions.filter { it.family is CacheFamily.Unclassified }.map { it.entry.key }.sorted()

        return PrunePlan(
            defaultBranch = defaultBranch,
            decisions = decisions.sortedBy { it.entry.key },
            totalRepoBytesBefore = totalRepoBytesBefore,
            totalDefaultBranchBytesBefore = totalDefaultBytesBefore,
            nonDefaultRefCount = nonDefaultCaches.size,
            nonDefaultRefBytes = nonDefaultBytes,
            reclaimableBytes = reclaimableBytes,
            projectedRepoBytesAfter = projectedAfter,
            summaryByFamily = summaryByPrefix,
            unclassifiedKeys = unclassifiedKeys,
        )
    }

    private fun evaluateUnclassified(classified: List<Pair<ActionsCacheEntry, CacheFamily>>): List<CacheDecision> =
        classified
            .filter { it.second is CacheFamily.Unclassified }
            .map { (entry, family) ->
                CacheDecision(
                    entry = entry,
                    family = family,
                    delete = false,
                    reason = PruneDecisionReason.UnclassifiedKey("fail-closed: unrecognized key"),
                )
            }

    private fun evaluateRetired(
        classified: List<Pair<ActionsCacheEntry, CacheFamily>>,
        now: Instant,
        minAgeMinutes: Long,
    ): List<CacheDecision> =
        classified
            .filter { it.second is CacheFamily.Retired }
            .map { (entry, family) ->
                graceCheckedDeletion(entry, family, now, minAgeMinutes, "retired ${family.familyName}")
            }

    private fun evaluateSingleActive(
        classified: List<Pair<ActionsCacheEntry, CacheFamily>>,
        now: Instant,
        minAgeMinutes: Long,
    ): List<CacheDecision> {
        val decisions = mutableListOf<CacheDecision>()
        val byFamily =
            classified
                .mapNotNull { (entry, fam) -> (fam as? CacheFamily.SingleActive)?.let { Triple(entry, fam, it.familyName) } }
                .groupBy { it.third }
        for ((familyName, group) in byFamily) {
            val keepCount = group.first().second.keepCount
            val sorted = group.sortedWith { a, b -> ENTRY_RECENCY_DESC.compare(a.first, b.first) }
            for ((idx, item) in sorted.withIndex()) {
                val entry = item.first
                val fam = item.second
                if (idx < keepCount) {
                    decisions.add(CacheDecision(entry, fam, delete = false, PruneDecisionReason.KeepLatest("newest $familyName")))
                } else {
                    decisions.add(graceCheckedDeletion(entry, fam, now, minAgeMinutes, "superseded $familyName"))
                }
            }
        }
        return decisions
    }

    private fun evaluatePartitioned(
        classified: List<Pair<ActionsCacheEntry, CacheFamily>>,
        now: Instant,
        minAgeMinutes: Long,
    ): List<CacheDecision> {
        val decisions = mutableListOf<CacheDecision>()
        val byFamily =
            classified
                .mapNotNull { (entry, fam) -> (fam as? CacheFamily.Partitioned)?.let { entry to fam } }
                .groupBy { it.second.familyName }

        for ((familyName, items) in byFamily) {
            val template = items.first().second
            val byBucket = items.groupBy { it.second.bucketKey }
            val bucketFittest =
                byBucket.entries
                    .sortedWith { a, b ->
                        val aBest =
                            a.value
                                .map { it.first }
                                .minWithOrNull(ENTRY_RECENCY_DESC)!!
                        val bBest =
                            b.value
                                .map { it.first }
                                .minWithOrNull(ENTRY_RECENCY_DESC)!!
                        val cmp = bBest.lastAccessedAt.compareTo(aBest.lastAccessedAt)
                        if (cmp != 0) cmp else ENTRY_RECENCY_DESC.compare(aBest, bBest)
                    }
            val liveBucketKeys = selectLiveBuckets(bucketFittest, template, now)

            for ((bucketKey, bucketItems) in byBucket) {
                val sorted = bucketItems.sortedWith { a, b -> ENTRY_RECENCY_DESC.compare(a.first, b.first) }
                val bucketIsLive = bucketKey in liveBucketKeys
                for ((idx, pair) in sorted.withIndex()) {
                    val (entry, fam) = pair
                    if (bucketIsLive && idx < fam.keepPerBucket) {
                        decisions.add(
                            CacheDecision(
                                entry,
                                fam,
                                delete = false,
                                PruneDecisionReason.KeepLatest("newest in $familyName[$bucketKey]"),
                            ),
                        )
                    } else {
                        val reason =
                            if (!bucketIsLive) {
                                "retired bucket $familyName[$bucketKey]"
                            } else {
                                "superseded in $familyName[$bucketKey]"
                            }
                        decisions.add(graceCheckedDeletion(entry, fam, now, minAgeMinutes, reason))
                    }
                }
            }
        }
        return decisions
    }

    private fun selectLiveBuckets(
        bucketFittest: List<Map.Entry<String, List<Pair<ActionsCacheEntry, CacheFamily.Partitioned>>>>,
        template: CacheFamily.Partitioned,
        now: Instant,
    ): Set<String> {
        val live = linkedSetOf<String>()
        val deadCutoff = template.deadBucketDays?.let { now.minus(Duration.ofDays(it)) }
        for (bucket in bucketFittest) {
            val newestAccess = bucket.value.maxOf { it.first.lastAccessedAt }
            val withinMax = template.maxBuckets == null || live.size < template.maxBuckets
            val stillFresh = deadCutoff == null || !newestAccess.isBefore(deadCutoff) || live.isEmpty()
            if (withinMax && stillFresh) {
                live.add(bucket.key)
            }
        }
        return live
    }

    private fun evaluateOpaqueGradleSubcaches(
        classified: List<Pair<ActionsCacheEntry, CacheFamily>>,
        now: Instant,
        repoBytesAfterExplicit: Long,
        highWaterMarkBytes: Long,
        keptHomeWindows: List<HomeWindow>,
        supersededHomeWindows: List<HomeWindow>,
        highPressureGraceMinutes: Long = OPAQUE_HIGH_PRESSURE_GRACE_MINUTES,
    ): List<CacheDecision> {
        val decisions = mutableListOf<CacheDecision>()
        val byFamily =
            classified
                .mapNotNull { (entry, fam) -> (fam as? CacheFamily.OpaqueGradleSubcache)?.let { entry to fam } }
                .groupBy { it.second.familyName }

        val stage1Overflow = mutableListOf<Pair<ActionsCacheEntry, CacheFamily.OpaqueGradleSubcache>>()
        val stage2Overflow = mutableListOf<Pair<ActionsCacheEntry, CacheFamily.OpaqueGradleSubcache>>()
        val minOpaqueAge = Duration.ofHours(OPAQUE_MIN_AGE_HOURS)
        val highPressureGrace = Duration.ofMinutes(highPressureGraceMinutes)

        for ((familyName, items) in byFamily) {
            val minKeep = opaqueMinKeep(familyName)
            val sorted = items.sortedWith { a, b -> OPAQUE_RECENCY_DESC.compare(a.first, b.first) }
            val (inKeptHomeIds, matchedKeptBuckets) =
                selectKeptHomeMatches(familyName, sorted.map { it.first }, keptHomeWindows)
            val remainingMinKeep = (minKeep - inKeptHomeIds.size).coerceAtLeast(0)
            val topReusedIds =
                sorted
                    .asSequence()
                    .filter { (entry, _) -> entry.id !in inKeptHomeIds }
                    .sortedWith { a, b ->
                        val aNearestBucket = nearestMatchingWindow(a.first.createdAt, supersededHomeWindows)?.bucketKey
                        val bNearestBucket = nearestMatchingWindow(b.first.createdAt, supersededHomeWindows)?.bucketKey
                        val aReplaced = !aNearestBucket.isNullOrEmpty() && aNearestBucket in matchedKeptBuckets
                        val bReplaced = !bNearestBucket.isNullOrEmpty() && bNearestBucket in matchedKeptBuckets
                        if (aReplaced != bReplaced) {
                            aReplaced.compareTo(bReplaced)
                        } else {
                            OPAQUE_RECENCY_DESC.compare(a.first, b.first)
                        }
                    }.take(remainingMinKeep)
                    .map { it.first.id }
                    .toSet()

            for (pair in sorted) {
                val (entry, fam) = pair
                val inKeptHomeWindow = entry.id in inKeptHomeIds
                val inTopReused = entry.id in topReusedIds
                val withinGrace = !isCreatedOlderThan(entry, now, highPressureGrace)
                if (inKeptHomeWindow || inTopReused || withinGrace) {
                    val reason =
                        when {
                            inKeptHomeWindow -> "within kept gradle-home-v2 creation window in $familyName"
                            inTopReused -> "top-$minKeep in $familyName"
                            else -> "< ${highPressureGraceMinutes}m createdAt grace floor in $familyName"
                        }
                    decisions.add(
                        CacheDecision(
                            entry,
                            fam,
                            delete = false,
                            PruneDecisionReason.KeepLatest(reason),
                        ),
                    )
                } else if (isOlderThan(entry, now, minOpaqueAge)) {
                    stage1Overflow.add(pair)
                } else {
                    stage2Overflow.add(pair)
                }
            }
        }

        val evictionOrder =
            compareBy<Pair<ActionsCacheEntry, CacheFamily.OpaqueGradleSubcache>> { opaqueEvictionTier(it.second.familyName) }
                .thenBy { it.first.lastAccessedAt }
                .thenBy { it.first.createdAt }
                .thenBy { it.first.id }

        // Stage 1: evict >24h orphans first (Tier 1 -> Tier 2 -> Tier 3, oldest-accessed first).
        // Stage 2: if repo total still exceeds HWM, evict 15m/20m..24h non-protected orphans in the same tier order.
        var projected = repoBytesAfterExplicit
        for ((stageLabel, pool) in listOf(
            "stage1 >${OPAQUE_MIN_AGE_HOURS}h" to stage1Overflow.sortedWith(evictionOrder),
            "stage2 high-pressure >${highPressureGraceMinutes}m" to stage2Overflow.sortedWith(evictionOrder),
        )) {
            for ((entry, fam) in pool) {
                if (projected > highWaterMarkBytes) {
                    decisions.add(
                        CacheDecision(
                            entry,
                            fam,
                            delete = true,
                            reason = PruneDecisionReason.DeleteSuperseded("opaque ${fam.familyName} $stageLabel overflow > ${formatGiB(highWaterMarkBytes)} threshold"),
                        ),
                    )
                    projected -= entry.sizeInBytes
                } else {
                    val reason =
                        if (stageLabel.startsWith("stage2")) {
                            "< ${OPAQUE_MIN_AGE_HOURS}h age floor (within ${formatGiB(highWaterMarkBytes)} target) in ${fam.familyName}"
                        } else {
                            "within ${formatGiB(highWaterMarkBytes)} target"
                        }
                    decisions.add(
                        CacheDecision(
                            entry,
                            fam,
                            delete = false,
                            reason = PruneDecisionReason.KeepLatest(reason),
                        ),
                    )
                }
            }
        }
        return decisions
    }

    private fun graceCheckedDeletion(
        entry: ActionsCacheEntry,
        family: CacheFamily,
        now: Instant,
        minAgeMinutes: Long,
        reasonText: String,
    ): CacheDecision {
        val grace = Duration.ofMinutes(minAgeMinutes)
        return if (isCreatedOlderThan(entry, now, grace)) {
            CacheDecision(entry, family, delete = true, reason = PruneDecisionReason.DeleteSuperseded(reasonText))
        } else {
            CacheDecision(
                entry,
                family,
                delete = false,
                reason = PruneDecisionReason.SkipGraceWindow("< ${minAgeMinutes}m grace window ($reasonText)"),
            )
        }
    }

    private fun selectKeptHomeMatches(
        familyName: String,
        entries: List<ActionsCacheEntry>,
        keptHomeWindows: List<HomeWindow>,
    ): Pair<Set<Long>, Set<String>> {
        val inKeptHomeIds = linkedSetOf<Long>()
        val matchedKeptBuckets = linkedSetOf<String>()
        val groupedByWindow = linkedMapOf<HomeWindow, MutableList<ActionsCacheEntry>>()
        for (entry in entries) {
            val nearest = nearestMatchingWindow(entry.createdAt, keptHomeWindows) ?: continue
            groupedByWindow.getOrPut(nearest) { mutableListOf() }.add(entry)
        }
        for ((window, matched) in groupedByWindow) {
            if (window.bucketKey.isNotEmpty()) {
                matchedKeptBuckets.add(window.bucketKey)
            }
            if (familyName in SINGLE_ENTRY_PER_HOME_FAMILIES) {
                val closest =
                    matched.minWith(
                        compareBy<ActionsCacheEntry> { Duration.between(it.createdAt, window.homeCreatedAt).abs() }
                            .thenBy { it.createdAt.isAfter(window.homeCreatedAt) }
                            .thenByDescending { it.createdAt }
                            .thenByDescending { it.lastAccessedAt }
                            .thenByDescending { it.id },
                    )
                inKeptHomeIds.add(closest.id)
            } else {
                matched.forEach { inKeptHomeIds.add(it.id) }
            }
        }
        return inKeptHomeIds to matchedKeptBuckets
    }

    private fun nearestMatchingWindow(
        instant: Instant,
        windows: List<HomeWindow>,
    ): HomeWindow? =
        windows
            .filter { it.contains(instant) }
            .minWithOrNull(
                compareBy<HomeWindow> { Duration.between(instant, it.homeCreatedAt).abs() }
                    .thenBy { instant.isAfter(it.homeCreatedAt) }
                    .thenBy { it.bucketKey },
            )

    private fun isCreatedOlderThan(
        entry: ActionsCacheEntry,
        now: Instant,
        minAge: Duration,
    ): Boolean {
        val cutoff = now.minus(minAge)
        return !entry.createdAt.isAfter(cutoff)
    }

    private fun isOlderThan(
        entry: ActionsCacheEntry,
        now: Instant,
        minAge: Duration,
    ): Boolean {
        val cutoff = now.minus(minAge)
        return !entry.createdAt.isAfter(cutoff) && !entry.lastAccessedAt.isAfter(cutoff)
    }

    private fun buildFamilySummary(decisions: List<CacheDecision>): List<PrefixSummary> =
        decisions
            .groupBy { it.family.familyName }
            .entries
            .map { (family, items) ->
                PrefixSummary(
                    familyName = family,
                    totalCount = items.size,
                    totalBytes = items.sumOf { it.entry.sizeInBytes },
                    deleteCount = items.count { it.delete },
                    deleteBytes = items.filter { it.delete }.sumOf { it.entry.sizeInBytes },
                )
            }.sortedByDescending { it.totalBytes }

    fun execute(
        repoArg: String?,
        branch: String,
        apply: Boolean,
        minAgeMinutes: Long? = null,
        client: GitHubApiClient = GhCliClient,
        now: Instant = Instant.now(),
        env: Map<String, String> = System.getenv(),
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        val repo =
            repoArg?.takeIf { it.isNotBlank() }
                ?: env["GITHUB_REPOSITORY"]?.takeIf { it.isNotBlank() }
                ?: client.resolveDefaultRepo().getOrElse { failure ->
                    err.println("ERROR: Unable to resolve repository: ${failure.message}")
                    return 1
                }

        val excludeRunId = env["GITHUB_RUN_ID"]?.trim()?.toLongOrNull()
        val activeRuns =
            client.countActiveRuns(repo, branch, excludeRunId).getOrElse { failure ->
                err.println("ERROR: Active-run safety check failed: ${failure.message}")
                return 1
            }
        val caches =
            client.listCaches(repo).getOrElse { failure ->
                err.println("ERROR: Unable to list Actions caches for $repo: ${failure.message}")
                return 1
            }
        val totalBefore = caches.sumOf { it.sizeInBytes }
        val burstMode = activeRuns > 0
        if (burstMode && totalBefore < HIGH_WATER_MARK_BYTES) {
            val msg = "Skipping master cache pruning: $activeRuns active (in_progress/queued) run(s) across repository."
            out.println(msg)
            appendSummaryIfConfigured(env, "## Master Cache Prune Skipped\n\n$msg\n", err)
            return 0
        }
        val resolvedMinAge = minAgeMinutes ?: if (burstMode) BURST_EMERGENCY_MIN_AGE_MINUTES else IDLE_MIN_AGE_MINUTES
        if (burstMode) {
            val msg =
                "Active run(s) detected across repository ($activeRuns), but cache total is " +
                    "${formatGiB(totalBefore)} (>= ${formatGiB(HIGH_WATER_MARK_BYTES)}); " +
                    "engaging burst-mode pruning (${maxOf(resolvedMinAge, BURST_EMERGENCY_MIN_AGE_MINUTES)}m createdAt grace)."
            out.println(msg)
        }
        val plan = planPrune(caches, branch, now, resolvedMinAge, burstMode = burstMode)
        val candidates = plan.decisions.filter { it.delete }

        var deletedCount = 0
        var alreadyGoneCount = 0
        var deletedBytes = 0L
        val deleteErrors = mutableListOf<String>()

        if (apply) {
            for (item in candidates) {
                when (val result = client.deleteCache(repo, item.entry.id)) {
                    DeleteCacheResult.Deleted -> {
                        deletedCount++
                        deletedBytes += item.entry.sizeInBytes
                    }
                    DeleteCacheResult.AlreadyGone -> {
                        alreadyGoneCount++
                    }
                    is DeleteCacheResult.Failed -> {
                        deleteErrors.add("cache ${item.entry.id} (${item.entry.key}): ${result.message}")
                    }
                }
            }
        }

        val md = renderMarkdown(repo, plan, apply, deletedCount, alreadyGoneCount, deletedBytes, deleteErrors)
        out.println(md)
        appendSummaryIfConfigured(env, md, err)

        val remainingBytes =
            if (apply) {
                (plan.totalRepoBytesBefore - deletedBytes).coerceAtLeast(0L)
            } else {
                plan.totalRepoBytesBefore
            }
        if (remainingBytes >= WARN_THRESHOLD_BYTES && env["GITHUB_ACTIONS"] == "true") {
            out.println("::warning::GitHub Actions cache usage for $repo is ${formatGiB(remainingBytes)} (>= ${formatGiB(WARN_THRESHOLD_BYTES)})")
        }
        if (deleteErrors.isNotEmpty()) {
            deleteErrors.forEach { err.println("ERROR: $it") }
            return 1
        }
        return 0
    }

    internal fun renderMarkdown(
        repo: String,
        plan: PrunePlan,
        apply: Boolean,
        deletedCount: Int,
        alreadyGoneCount: Int,
        deletedBytes: Long,
        deleteErrors: List<String>,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("## Master Cache Pruning (${if (apply) "APPLY" else "DRY-RUN"}): `$repo` (`refs/heads/${plan.defaultBranch}`)")
        sb.appendLine()
        sb.appendLine(
            "- **Total cache before**: ${formatGiB(plan.totalRepoBytesBefore)} " +
                "(`refs/heads/${plan.defaultBranch}`: ${formatGiB(plan.totalDefaultBranchBytesBefore)}, " +
                "other refs: ${plan.nonDefaultRefCount} entries / ${formatGiB(plan.nonDefaultRefBytes)})",
        )
        sb.appendLine("- **Reclaimable candidates**: ${plan.decisions.count { it.delete }} entries (${formatGiB(plan.reclaimableBytes)})")
        if (apply) {
            sb.appendLine("- **Deleted**: $deletedCount entries (${formatGiB(deletedBytes)}), already evicted: $alreadyGoneCount, errors: ${deleteErrors.size}")
            sb.appendLine("- **Remaining estimate**: ${formatGiB((plan.totalRepoBytesBefore - deletedBytes).coerceAtLeast(0L))}")
        } else {
            sb.appendLine("- **Projected after apply**: ${formatGiB(plan.projectedRepoBytesAfter)}")
        }
        sb.appendLine()
        sb.appendLine("| Cache Family | Entries | Current Size | Prune Candidates | Reclaimable |")
        sb.appendLine("|---|---:|---:|---:|---:|")
        for (row in plan.summaryByFamily) {
            sb.appendLine("| `${row.familyName}` | ${row.totalCount} | ${formatMiB(row.totalBytes)} | ${row.deleteCount} | ${formatMiB(row.deleteBytes)} |")
        }
        if (plan.unclassifiedKeys.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("> Unclassified keys preserved fail-closed (${plan.unclassifiedKeys.size}): ${plan.unclassifiedKeys.joinToString(", ") { "`$it`" }}")
        }
        return sb.toString().trimEnd()
    }

    internal fun appendSummaryIfConfigured(
        env: Map<String, String>,
        markdown: String,
        err: PrintWriter,
    ) {
        val summaryPath = env["GITHUB_STEP_SUMMARY"]?.trim().orEmpty()
        if (summaryPath.isEmpty()) return
        try {
            Files.writeString(
                Path.of(summaryPath),
                "$markdown\n\n",
                Charsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND,
            )
        } catch (failure: IOException) {
            err.println("WARNING: Failed writing GITHUB_STEP_SUMMARY ($summaryPath): ${failure.message ?: "I/O error"}")
        }
    }

    internal fun formatGiB(bytes: Long): String = "%.2f GB".format(java.util.Locale.US, bytes / 1_000_000_000.0)

    internal fun formatMiB(bytes: Long): String = "%.1f MB".format(java.util.Locale.US, bytes / 1_000_000.0)
}
