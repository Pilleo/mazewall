package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.FrameMatchingSupport
import dev.mazewall.sbob.core.internal.ParsedResilienceEventFile
import dev.mazewall.sbob.core.internal.ResilienceEventLogParser
import dev.mazewall.sbob.core.internal.ResilienceEventRecord
import java.nio.file.Path
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Offline advisory reconciler combining a static [ResilienceInventory] with one or more
 * KernelHound `kernelhound-resilience-events-{pid}.jsonl` logs.
 *
 * Always produces a non-governing [ResilienceCoverageReport] with `policyEligibility = false`.
 */
public object ResilienceCoverageReconciler {
    /** Reconciles [inventory] against [eventFiles], marking all domains `UNRECORDED` when [eventFiles] is empty. */
    public fun reconcile(
        inventory: ResilienceInventory,
        eventFiles: List<Path>,
    ): ResilienceCoverageReport {
        if (eventFiles.isEmpty()) {
            return CoverageProjector.buildUnrecordedReport(inventory)
        }
        val parsedFiles = eventFiles.map(ResilienceEventLogParser::parseFile)
        val truncated = parsedFiles.any { it.truncated }
        val droppedTotal = parsedFiles.sumOf { it.droppedObservationCount }
        val ctx = AggregationContext(StaticIndex(inventory))
        parsedFiles.forEachIndexed { fileIdx, file ->
            CoverageIngestor.ingestFile(fileIdx, file, ctx)
        }
        CoverageIngestor.finalizeScopeEffects(ctx)
        val resources = CoverageProjector.buildResourceCoverage(inventory, ctx, truncated)
        val transactions = CoverageProjector.buildTransactionCoverage(inventory, ctx, truncated)
        val concurrency = CoverageProjector.buildConcurrencyCoverage(inventory, ctx)
        val threadSummary = CoverageProjector.buildThreadLeakSummary(ctx.scopes.values, truncated)
        val blindSpots =
            CoverageProjector.buildBlindSpots(
                inventory = inventory,
                truncated = truncated,
                droppedTotal = droppedTotal,
                resources = resources,
                transactions = transactions,
                hasUnscopedEvents = ctx.scopes.keys.any { it.scopeId == 0L },
            )
        val recommendations = CoverageRecommender.buildRecommendations(resources, transactions, concurrency, threadSummary)
        return ResilienceCoverageReport(
            schemaVersion = ResilienceCoverageReport.CURRENT_SCHEMA_VERSION,
            policyEligibility = false,
            jarName = inventory.jarName,
            profileName = inventory.profileName,
            canonicalContentSha256 = inventory.canonicalContentSha256,
            eventFileCount = parsedFiles.size,
            truncated = truncated,
            witnessSummary = ctx.witnessCounts.toSummary(),
            resources = resources,
            transactions = transactions,
            concurrency = concurrency,
            threadLeakSummary = threadSummary,
            recommendations = recommendations,
            blindSpots = blindSpots,
        )
    }
}

private data class ScopeKey(
    val fileIndex: Int,
    val scopeId: Long,
)

private class ScopeAccumulator {
    var forbidFdLeaks: Boolean = false
    var forbidThreadLeaks: Boolean = false
    var forbidNativeThreadLeaks: Boolean = false
    val fdLeakViolations: MutableSet<String> = TreeSet()
    val platformThreadLeakDetails: MutableSet<String> = TreeSet()
    val nativeThreadLeakDetails: MutableSet<String> = TreeSet()
    val violationRules: MutableSet<String> = TreeSet()
    val faultErrnos: MutableSet<String> = TreeSet()
    val matchedTxSiteIds: MutableSet<String> = TreeSet()
    val matchedResourceSiteIds: MutableSet<String> = TreeSet()
    val rootMatchedFaultTxIds: MutableSet<String> = TreeSet()
    val witnessKinds: MutableSet<ResilienceWitnessKind> = TreeSet()
}

private class WitnessCounts {
    var scoped: Int = 0
    var sharedAsync: Int = 0
    var ambient: Int = 0
    var jdkPlumbing: Int = 0
    var escape: Int = 0

    fun record(kind: ResilienceWitnessKind) {
        when (kind) {
            ResilienceWitnessKind.SCOPED_WITNESS -> scoped++
            ResilienceWitnessKind.SHARED_ASYNC_WITNESS -> sharedAsync++
            ResilienceWitnessKind.UNATTRIBUTED_AMBIENT -> ambient++
            ResilienceWitnessKind.JDK_IMPLICIT_PLUMBING -> jdkPlumbing++
            ResilienceWitnessKind.OUT_OF_MODEL_ESCAPE -> escape++
        }
    }

    fun toSummary(): WitnessSummary =
        WitnessSummary(
            scopedWitnessCount = scoped,
            sharedAsyncWitnessCount = sharedAsync,
            unattributedAmbientCount = ambient,
            jdkImplicitPlumbingCount = jdkPlumbing,
            outOfModelEscapeCount = escape,
        )
}

private class ResourceAccumulator {
    val scopes: MutableSet<ScopeKey> = LinkedHashSet()
    val faultErrnos: MutableSet<String> = TreeSet()
    val witnessKinds: MutableSet<ResilienceWitnessKind> = TreeSet()
    val ambiguousSiblings: MutableSet<String> = TreeSet()
    var exercised: Boolean = false
    var leakDetected: Boolean = false
    var checkedCleanScope: Boolean = false
    var uncheckedScope: Boolean = false
}

private class TransactionAccumulator {
    val scopes: MutableSet<ScopeKey> = LinkedHashSet()
    val faultErrnos: MutableSet<String> = TreeSet()
    val violationRules: MutableSet<String> = TreeSet()
    val witnessKinds: MutableSet<ResilienceWitnessKind> = TreeSet()
    val ambiguousSiblings: MutableSet<String> = TreeSet()
    var rootMatched: Boolean = false
    var faultWithRootOnStack: Boolean = false
    var sliceSinkFaultOnly: Boolean = false
    var violationInFaultedScope: Boolean = false
    var violationInHappyPathScope: Boolean = false
}

private class StaticIndex(
    val inventory: ResilienceInventory,
) {
    val resourcesByCallerKey: Map<String, List<ResourceSite>> =
        inventory.resourceSites.groupBy { FrameMatchingSupport.methodKey(it.callerMethod) }
    val resourcesByCalleeKey: Map<String, List<ResourceSite>> =
        inventory.resourceSites.groupBy { FrameMatchingSupport.methodKey(it.calleeMethod) }
    val txByMethodKey: Map<String, List<TransactionBoundary>> =
        inventory.transactionBoundaries.groupBy { FrameMatchingSupport.methodKey(it.method) }
    val concurrencyCallerKeys: Set<String> =
        inventory.concurrencySites.map { FrameMatchingSupport.methodKey(it.callerMethod) }.toSet()
}

private class AggregationContext(
    val index: StaticIndex,
) {
    val scopes: MutableMap<ScopeKey, ScopeAccumulator> = LinkedHashMap()
    val resourceAcc: Map<String, ResourceAccumulator> =
        index.inventory.resourceSites.associate { it.id to ResourceAccumulator() }
    val txAcc: Map<String, TransactionAccumulator> =
        index.inventory.transactionBoundaries.associate { it.id to TransactionAccumulator() }
    val witnessCounts: WitnessCounts = WitnessCounts()
    val activeConcurrencyCallers: MutableSet<String> = LinkedHashSet()
}

private object CoverageIngestor {
    private val resourceOpenSyscalls: Set<String> =
        setOf(
            "open",
            "openat",
            "openat2",
            "socket",
            "connect",
            "accept",
            "accept4",
            "pipe",
            "pipe2",
            "eventfd",
            "eventfd2",
            "epoll_create",
            "epoll_create1",
        )

    fun ingestFile(
        fileIdx: Int,
        file: ParsedResilienceEventFile,
        ctx: AggregationContext,
    ) {
        for (record in file.records) {
            when (record) {
                is ResilienceEventRecord.ScopeOpen -> {
                    val scope = ctx.scopes.computeIfAbsent(ScopeKey(fileIdx, record.scopeId)) { ScopeAccumulator() }
                    scope.forbidFdLeaks = scope.forbidFdLeaks || record.forbidFdLeaks
                    scope.forbidThreadLeaks = scope.forbidThreadLeaks || record.forbidThreadLeaks
                    scope.forbidNativeThreadLeaks = scope.forbidNativeThreadLeaks || record.forbidNativeThreadLeaks
                }
                is ResilienceEventRecord.ScopeClose ->
                    ctx.scopes.computeIfAbsent(ScopeKey(fileIdx, record.scopeId)) { ScopeAccumulator() }
                is ResilienceEventRecord.Observation -> ingestObservation(ScopeKey(fileIdx, record.scopeId), record, ctx)
                is ResilienceEventRecord.FaultDelivered -> ingestFault(ScopeKey(fileIdx, record.scopeId), record, ctx)
                is ResilienceEventRecord.Violation -> ingestViolation(ScopeKey(fileIdx, record.scopeId), record, ctx)
                is ResilienceEventRecord.SessionEnd -> Unit
            }
        }
    }

    fun finalizeScopeEffects(ctx: AggregationContext) {
        for ((scopeKey, scope) in ctx.scopes) {
            finalizeScopeResources(scopeKey, scope, ctx)
            finalizeScopeTransactions(scopeKey, scope, ctx)
        }
    }

    private fun ingestObservation(
        scopeKey: ScopeKey,
        obs: ResilienceEventRecord.Observation,
        ctx: AggregationContext,
    ) {
        val scope = ctx.scopes.computeIfAbsent(scopeKey) { ScopeAccumulator() }
        val isResourceSyscall = obs.syscall in resourceOpenSyscalls || obs.fdKind != null
        val stack =
            obs.stackTrace.ifEmpty {
                obs.matchedFrame?.let { listOfNotNull(parseFrameSpec(it)) }.orEmpty()
            }
        if (stack.isNotEmpty()) {
            attributeFromStack(scopeKey, scope, stack, isFault = false, errnoName = null, ctx = ctx)
        } else {
            val kind =
                if (isResourceSyscall) {
                    ResilienceWitnessKind.UNATTRIBUTED_AMBIENT
                } else {
                    ResilienceWitnessKind.JDK_IMPLICIT_PLUMBING
                }
            scope.witnessKinds.add(kind)
            ctx.witnessCounts.record(kind)
        }
    }

    private fun ingestFault(
        scopeKey: ScopeKey,
        fault: ResilienceEventRecord.FaultDelivered,
        ctx: AggregationContext,
    ) {
        val scope = ctx.scopes.computeIfAbsent(scopeKey) { ScopeAccumulator() }
        scope.faultErrnos.add(fault.errnoName)
        val stack =
            fault.stackTrace.ifEmpty {
                fault.matchedFrame?.let { listOfNotNull(parseFrameSpec(it)) }.orEmpty()
            }
        if (stack.isNotEmpty()) {
            attributeFromStack(scopeKey, scope, stack, isFault = true, errnoName = fault.errnoName, ctx = ctx)
        } else {
            val kind = ResilienceWitnessKind.UNATTRIBUTED_AMBIENT
            scope.witnessKinds.add(kind)
            ctx.witnessCounts.record(kind)
        }
    }

    private fun ingestViolation(
        scopeKey: ScopeKey,
        violation: ResilienceEventRecord.Violation,
        ctx: AggregationContext,
    ) {
        val scope = ctx.scopes.computeIfAbsent(scopeKey) { ScopeAccumulator() }
        scope.violationRules.add(violation.rule)
        when (violation.rule) {
            "NATIVE_THREAD_LEAK_DETECTED" ->
                scope.nativeThreadLeakDetails.add(violation.detail.ifBlank { violation.rule })
            "THREAD_LEAK_DETECTED" ->
                scope.platformThreadLeakDetails.add(violation.detail.ifBlank { violation.rule })
            "FD_LEAK_DETECTED" ->
                scope.fdLeakViolations.add(violation.rule)
        }
    }

    private fun attributeFromStack(
        scopeKey: ScopeKey,
        scope: ScopeAccumulator,
        stack: List<RuntimeStackFrame>,
        isFault: Boolean,
        errnoName: String?,
        ctx: AggregationContext,
    ) {
        val matchedTx = matchTransactions(stack, ctx.index)
        val matchedRes = matchResources(stack, ctx.index)
        stack.forEach { frame ->
            val key = FrameMatchingSupport.frameKey(frame)
            if (key in ctx.index.concurrencyCallerKeys) {
                ctx.activeConcurrencyCallers.add(key)
            }
        }
        val hasNonJdk = stack.any { !FrameMatchingSupport.isJdkFrame(it) }
        val witness =
            classifyWitness(
                hasTx = matchedTx.isNotEmpty(),
                hasRes = matchedRes.isNotEmpty(),
                hasNonJdk = hasNonJdk,
                inActiveScope = scopeKey.scopeId > 0L,
            )
        scope.witnessKinds.add(witness)
        ctx.witnessCounts.record(witness)

        recordTransactionMatches(scopeKey, scope, matchedTx, isFault, errnoName, witness, ctx)
        recordResourceMatches(scopeKey, scope, matchedRes, isFault, errnoName, witness, ctx)
    }

    private fun classifyWitness(
        hasTx: Boolean,
        hasRes: Boolean,
        hasNonJdk: Boolean,
        inActiveScope: Boolean,
    ): ResilienceWitnessKind =
        when {
            (hasTx || hasRes) && inActiveScope -> ResilienceWitnessKind.SCOPED_WITNESS
            hasTx || hasRes -> ResilienceWitnessKind.SHARED_ASYNC_WITNESS
            hasNonJdk -> ResilienceWitnessKind.OUT_OF_MODEL_ESCAPE
            else -> ResilienceWitnessKind.JDK_IMPLICIT_PLUMBING
        }

    private fun recordTransactionMatches(
        scopeKey: ScopeKey,
        scope: ScopeAccumulator,
        matchedTx: List<TransactionBoundary>,
        isFault: Boolean,
        errnoName: String?,
        witness: ResilienceWitnessKind,
        ctx: AggregationContext,
    ) {
        val ambiguous = matchedTx.size > 1
        val siblingIds = if (ambiguous) matchedTx.map { it.id }.sorted() else emptyList()
        for (tx in matchedTx) {
            val acc = ctx.txAcc[tx.id] ?: continue
            acc.scopes.add(scopeKey)
            acc.witnessKinds.add(witness)
            acc.rootMatched = true
            if (ambiguous) acc.ambiguousSiblings.addAll(siblingIds.filter { it != tx.id })
            if (isFault) {
                acc.faultWithRootOnStack = true
                errnoName?.let(acc.faultErrnos::add)
                scope.rootMatchedFaultTxIds.add(tx.id)
            }
            scope.matchedTxSiteIds.add(tx.id)
        }
    }

    private fun recordResourceMatches(
        scopeKey: ScopeKey,
        scope: ScopeAccumulator,
        matchedRes: List<ResourceSite>,
        isFault: Boolean,
        errnoName: String?,
        witness: ResilienceWitnessKind,
        ctx: AggregationContext,
    ) {
        val ambiguous = matchedRes.size > 1 && matchedRes.map { FrameMatchingSupport.methodKey(it.callerMethod) }.distinct().size == 1
        val siblingIds = if (ambiguous) matchedRes.map { it.id }.sorted() else emptyList()
        for (res in matchedRes) {
            val acc = ctx.resourceAcc[res.id] ?: continue
            acc.scopes.add(scopeKey)
            acc.exercised = true
            acc.witnessKinds.add(witness)
            if (ambiguous) acc.ambiguousSiblings.addAll(siblingIds.filter { it != res.id })
            if (isFault) {
                errnoName?.let(acc.faultErrnos::add)
            }
            scope.matchedResourceSiteIds.add(res.id)
        }
    }

    private fun finalizeScopeResources(
        scopeKey: ScopeKey,
        scope: ScopeAccumulator,
        ctx: AggregationContext,
    ) {
        val isUnscoped = scopeKey.scopeId == 0L
        for (resId in scope.matchedResourceSiteIds) {
            val acc = ctx.resourceAcc[resId] ?: continue
            when {
                !isUnscoped && scope.fdLeakViolations.isNotEmpty() -> acc.leakDetected = true
                !isUnscoped && scope.forbidFdLeaks -> acc.checkedCleanScope = true
                else -> acc.uncheckedScope = true
            }
        }
    }

    private fun finalizeScopeTransactions(
        scopeKey: ScopeKey,
        scope: ScopeAccumulator,
        ctx: AggregationContext,
    ) {
        val hasFaults = scope.faultErrnos.isNotEmpty()
        val sinkOnlyFault = hasFaults && scope.rootMatchedFaultTxIds.isEmpty()
        val hasViolations = scope.violationRules.isNotEmpty()
        for (txId in scope.matchedTxSiteIds) {
            val acc = ctx.txAcc[txId] ?: continue
            if (sinkOnlyFault) {
                acc.sliceSinkFaultOnly = true
                acc.faultErrnos.addAll(scope.faultErrnos)
            }
            if (hasViolations && scopeKey in acc.scopes) {
                if (hasFaults) {
                    acc.violationInFaultedScope = true
                } else {
                    acc.violationInHappyPathScope = true
                }
                acc.violationRules.addAll(scope.violationRules)
            }
        }
    }

    private fun matchTransactions(
        stack: List<RuntimeStackFrame>,
        index: StaticIndex,
    ): List<TransactionBoundary> {
        val matched = LinkedHashMap<String, TransactionBoundary>()
        for (frame in stack) {
            val candidates = index.txByMethodKey[FrameMatchingSupport.frameKey(frame)].orEmpty()
            val fullSig = FrameMatchingSupport.fullFrameSignature(frame)
            val narrowed = if (fullSig != null) candidates.filter { it.method == fullSig }.ifEmpty { candidates } else candidates
            narrowed.forEach { matched[it.id] = it }
        }
        return matched.values.toList()
    }

    private fun matchResources(
        stack: List<RuntimeStackFrame>,
        index: StaticIndex,
    ): List<ResourceSite> {
        val matched = LinkedHashMap<String, ResourceSite>()
        for (frame in stack) {
            val key = FrameMatchingSupport.frameKey(frame)
            val fullSig = FrameMatchingSupport.fullFrameSignature(frame)
            val byCaller = index.resourcesByCallerKey[key].orEmpty()
            val callerNarrowed = narrowResources(byCaller, fullSig, frame.bytecodeIndex, useCaller = true)
            callerNarrowed.forEach { matched[it.id] = it }
            if (callerNarrowed.isEmpty()) {
                val byCallee = index.resourcesByCalleeKey[key].orEmpty()
                val calleeNarrowed = narrowResources(byCallee, fullSig, frame.bytecodeIndex, useCaller = false)
                calleeNarrowed.forEach { matched[it.id] = it }
            }
        }
        return matched.values.toList()
    }

    private fun narrowResources(
        candidates: List<ResourceSite>,
        fullSig: String?,
        bytecodeIndex: Int,
        useCaller: Boolean,
    ): List<ResourceSite> {
        if (candidates.isEmpty()) return emptyList()
        val bySig =
            if (fullSig != null) {
                candidates.filter { (if (useCaller) it.callerMethod else it.calleeMethod) == fullSig }.ifEmpty { candidates }
            } else {
                candidates
            }
        return if (bytecodeIndex >= 0) {
            bySig.filter { it.bytecodeIndex == bytecodeIndex }.ifEmpty { bySig }
        } else {
            bySig
        }
    }

    private fun parseFrameSpec(raw: String): RuntimeStackFrame? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val hashIdx = trimmed.indexOf('#')
        val (ownerPart, rest) =
            if (hashIdx >= 0) {
                trimmed.substring(0, hashIdx) to trimmed.substring(hashIdx + 1)
            } else {
                val dotIdx = trimmed.lastIndexOf('.')
                if (dotIdx <= 0) return null
                trimmed.substring(0, dotIdx) to trimmed.substring(dotIdx + 1)
            }
        val descIdx = rest.indexOf('(')
        val methodName = if (descIdx >= 0) rest.substring(0, descIdx) else rest
        val descriptor = if (descIdx >= 0) rest.substring(descIdx) else null
        return RuntimeStackFrame(
            className = ownerPart,
            methodName = methodName,
            descriptor = descriptor,
            bytecodeIndex = -1,
        )
    }
}

private object CoverageProjector {
    fun buildUnrecordedReport(inventory: ResilienceInventory): ResilienceCoverageReport {
        val resources =
            inventory.resourceSites.map { site ->
                ResourceSiteCoverage(site.id, site.callerMethod, site.calleeMethod, ResourceCoverageState.UNRECORDED)
            }
        val transactions =
            inventory.transactionBoundaries.map { tx ->
                TransactionBoundaryCoverage(tx.id, tx.method, tx.kind, TransactionCoverageState.UNRECORDED, riskTags = tx.riskTags)
            }
        val concurrency =
            inventory.concurrencySites.map { site ->
                ConcurrencySiteCoverage(
                    site.id,
                    site.callerMethod,
                    site.calleeMethod,
                    site.kind,
                    ConcurrencyCoverageState.UNRECORDED,
                    site.hygieneTags,
                )
            }
        val threadSummary = ThreadLeakSummary(ThreadCheckStatus.UNRECORDED, ThreadCheckStatus.UNRECORDED)
        val blindSpots = inventory.blindSpots + "No resilience event log files were provided; all domains are UNRECORDED."
        return ResilienceCoverageReport(
            schemaVersion = ResilienceCoverageReport.CURRENT_SCHEMA_VERSION,
            policyEligibility = false,
            jarName = inventory.jarName,
            profileName = inventory.profileName,
            canonicalContentSha256 = inventory.canonicalContentSha256,
            eventFileCount = 0,
            truncated = false,
            resources = resources,
            transactions = transactions,
            concurrency = concurrency,
            threadLeakSummary = threadSummary,
            recommendations = CoverageRecommender.buildRecommendations(resources, transactions, concurrency, threadSummary),
            blindSpots = blindSpots,
        )
    }

    fun buildResourceCoverage(
        inventory: ResilienceInventory,
        ctx: AggregationContext,
        truncated: Boolean,
    ): List<ResourceSiteCoverage> =
        inventory.resourceSites.map { site ->
            val acc = ctx.resourceAcc.getValue(site.id)
            val state =
                when {
                    acc.leakDetected -> ResourceCoverageState.LEAK_DETECTED
                    acc.ambiguousSiblings.isNotEmpty() -> ResourceCoverageState.AMBIGUOUS_SITE
                    truncated && acc.exercised -> ResourceCoverageState.INCOMPLETE_OVERFLOW
                    acc.checkedCleanScope -> ResourceCoverageState.LEAK_CHECKED_CLEAN
                    acc.uncheckedScope || acc.exercised -> ResourceCoverageState.EXERCISED_UNCHECKED
                    else -> ResourceCoverageState.UNEXERCISED
                }
            ResourceSiteCoverage(
                siteId = site.id,
                callerMethod = site.callerMethod,
                calleeMethod = site.calleeMethod,
                state = state,
                witnessKinds = acc.witnessKinds.sortedBy { it.ordinal },
                observedFaultErrnos = acc.faultErrnos.toSortedSet(),
                cleanOnHappyPathOnly = state == ResourceCoverageState.LEAK_CHECKED_CLEAN && acc.faultErrnos.isEmpty(),
                ambiguousSiblingSiteIds = acc.ambiguousSiblings.sorted(),
            )
        }

    fun buildTransactionCoverage(
        inventory: ResilienceInventory,
        ctx: AggregationContext,
        truncated: Boolean,
    ): List<TransactionBoundaryCoverage> =
        inventory.transactionBoundaries.map { tx ->
            val acc = ctx.txAcc.getValue(tx.id)
            val state =
                when {
                    acc.violationInFaultedScope -> TransactionCoverageState.FAULT_INJECTED_VIOLATION
                    acc.violationInHappyPathScope -> TransactionCoverageState.HAPPY_PATH_VIOLATION
                    acc.ambiguousSiblings.isNotEmpty() -> TransactionCoverageState.AMBIGUOUS_SITE
                    acc.faultWithRootOnStack && !truncated -> TransactionCoverageState.FAULT_INJECTED_CLEAN
                    acc.sliceSinkFaultOnly -> TransactionCoverageState.SLICE_SINK_FAULTED_ONLY
                    acc.rootMatched -> TransactionCoverageState.EXERCISED_HAPPY_PATH_ONLY
                    else -> TransactionCoverageState.UNEXERCISED
                }
            TransactionBoundaryCoverage(
                siteId = tx.id,
                method = tx.method,
                kind = tx.kind,
                state = state,
                witnessKinds = acc.witnessKinds.sortedBy { it.ordinal },
                observedFaultErrnos = acc.faultErrnos.toSortedSet(),
                violationRules = acc.violationRules.toSortedSet(),
                riskTags = tx.riskTags,
                ambiguousSiblingSiteIds = acc.ambiguousSiblings.sorted(),
            )
        }

    fun buildConcurrencyCoverage(
        inventory: ResilienceInventory,
        ctx: AggregationContext,
    ): List<ConcurrencySiteCoverage> =
        inventory.concurrencySites.map { site ->
            val state =
                if (FrameMatchingSupport.methodKey(site.callerMethod) in ctx.activeConcurrencyCallers) {
                    ConcurrencyCoverageState.STATIC_ONLY
                } else {
                    ConcurrencyCoverageState.UNEXERCISED
                }
            ConcurrencySiteCoverage(site.id, site.callerMethod, site.calleeMethod, site.kind, state, site.hygieneTags)
        }

    fun buildThreadLeakSummary(
        scopes: Collection<ScopeAccumulator>,
        truncated: Boolean,
    ): ThreadLeakSummary {
        val platformLeaks = scopes.flatMapTo(TreeSet()) { it.platformThreadLeakDetails }
        val nativeLeaks = scopes.flatMapTo(TreeSet()) { it.nativeThreadLeakDetails }
        val platformChecked = scopes.any { it.forbidThreadLeaks }
        val nativeChecked = scopes.any { it.forbidNativeThreadLeaks }
        return ThreadLeakSummary(
            platformThreadCheck = resolveThreadStatus(platformLeaks.isNotEmpty(), truncated, platformChecked),
            nativeThreadCheck = resolveThreadStatus(nativeLeaks.isNotEmpty(), truncated, nativeChecked),
            leakedThreadNames = (platformLeaks + nativeLeaks).sorted(),
        )
    }

    fun buildBlindSpots(
        inventory: ResilienceInventory,
        truncated: Boolean,
        droppedTotal: Long,
        resources: List<ResourceSiteCoverage>,
        transactions: List<TransactionBoundaryCoverage>,
        hasUnscopedEvents: Boolean,
    ): List<String> =
        buildList {
            addAll(inventory.blindSpots)
            if (truncated) {
                add("Event log observation buffer overflowed (droppedObservationCount=$droppedTotal); affected checks are INCOMPLETE_OVERFLOW.")
            }
            if (resources.any { it.state == ResourceCoverageState.AMBIGUOUS_SITE } ||
                transactions.any { it.state == TransactionCoverageState.AMBIGUOUS_SITE }
            ) {
                add("One or more frames lacked bytecodeIndex (bci=-1) and matched multiple sibling static sites (AMBIGUOUS_SITE).")
            }
            if (hasUnscopedEvents) {
                add("Unscoped events (scopeId=0) were present; scope-level FD leak violations were not propagated across unrelated resource sites.")
            }
        }

    private fun resolveThreadStatus(
        hasLeak: Boolean,
        truncated: Boolean,
        checked: Boolean,
    ): ThreadCheckStatus =
        when {
            hasLeak -> ThreadCheckStatus.LEAK_DETECTED
            truncated -> ThreadCheckStatus.INCOMPLETE_OVERFLOW
            checked -> ThreadCheckStatus.CHECKED_CLEAN
            else -> ThreadCheckStatus.UNCHECKED
        }
}

private object CoverageRecommender {
    private const val PRIORITY_VIOLATION_OR_LEAK = 1
    private const val PRIORITY_INCOMPLETE_OR_AMBIGUOUS = 2
    private const val PRIORITY_UNCHECKED_OR_HAPPY_ONLY = 3
    private const val PRIORITY_UNEXERCISED_OR_UNRECORDED = 4
    private const val PRIORITY_STATIC_HYGIENE = 5

    fun buildRecommendations(
        resources: List<ResourceSiteCoverage>,
        transactions: List<TransactionBoundaryCoverage>,
        concurrency: List<ConcurrencySiteCoverage>,
        threadSummary: ThreadLeakSummary,
    ): List<ResilienceRecommendation> =
        buildList {
            resources.forEach { res -> recommendResource(res)?.let(::add) }
            transactions.forEach { tx -> recommendTransaction(tx)?.let(::add) }
            concurrency.forEach { site -> recommendConcurrency(site)?.let(::add) }
            recommendThreadCheck("platform", threadSummary.platformThreadCheck)?.let(::add)
            recommendThreadCheck("native", threadSummary.nativeThreadCheck)?.let(::add)
        }.sortedWith(compareBy({ it.priorityRank }, { it.domain.ordinal }, { it.siteId }))

    private fun rec(
        rank: Int,
        domain: ResilienceDomain,
        siteId: String,
        summary: String,
        rationale: String,
    ): ResilienceRecommendation = ResilienceRecommendation(rank, domain, siteId, summary, rationale)

    private fun recommendResource(res: ResourceSiteCoverage): ResilienceRecommendation? =
        when (res.state) {
            ResourceCoverageState.LEAK_DETECTED ->
                rec(PRIORITY_VIOLATION_OR_LEAK, ResilienceDomain.RESOURCE, res.siteId, "Fix detected FD leak", "Scope reported FD_LEAK violation for ${res.callerMethod}.")
            ResourceCoverageState.INCOMPLETE_OVERFLOW ->
                rec(PRIORITY_INCOMPLETE_OR_AMBIGUOUS, ResilienceDomain.RESOURCE, res.siteId, "Re-run with smaller test slice", "Event buffer overflowed; leak cleanliness is unproven.")
            ResourceCoverageState.AMBIGUOUS_SITE ->
                rec(PRIORITY_INCOMPLETE_OR_AMBIGUOUS, ResilienceDomain.RESOURCE, res.siteId, "Disambiguate sibling site", "Frame lacked bytecodeIndex (bci=-1) across sibling sites.")
            ResourceCoverageState.EXERCISED_UNCHECKED ->
                rec(PRIORITY_UNCHECKED_OR_HAPPY_ONLY, ResilienceDomain.RESOURCE, res.siteId, "Enable forbidFdLeaks check", "Resource site was exercised without FD leak checking.")
            ResourceCoverageState.LEAK_CHECKED_CLEAN ->
                if (res.cleanOnHappyPathOnly) {
                    val rationale = "Site was checked clean on happy path only (no fault errnos)."
                    rec(PRIORITY_UNCHECKED_OR_HAPPY_ONLY, ResilienceDomain.RESOURCE, res.siteId, "Add fault injection for resource path", rationale)
                } else {
                    null
                }
            ResourceCoverageState.UNEXERCISED ->
                rec(PRIORITY_UNEXERCISED_OR_UNRECORDED, ResilienceDomain.RESOURCE, res.siteId, "Add test exercising resource site", "No recorded event matched ${res.callerMethod}.")
            ResourceCoverageState.UNRECORDED ->
                rec(PRIORITY_UNEXERCISED_OR_UNRECORDED, ResilienceDomain.RESOURCE, res.siteId, "Record resilience events", "No event log files were provided.")
        }

    private fun recommendTransaction(tx: TransactionBoundaryCoverage): ResilienceRecommendation? =
        when (tx.state) {
            TransactionCoverageState.FAULT_INJECTED_VIOLATION -> {
                val rules = tx.violationRules.joinToString(",")
                rec(PRIORITY_VIOLATION_OR_LEAK, ResilienceDomain.TRANSACTION, tx.siteId, "Fix violation under fault injection", "Violation observed for ${tx.method}: $rules.")
            }
            TransactionCoverageState.HAPPY_PATH_VIOLATION -> {
                val rules = tx.violationRules.joinToString(",")
                val rationale = "Violation observed for ${tx.method} without fault injection: $rules."
                rec(PRIORITY_VIOLATION_OR_LEAK, ResilienceDomain.TRANSACTION, tx.siteId, "Fix violation on happy path", rationale)
            }
            TransactionCoverageState.AMBIGUOUS_SITE ->
                rec(PRIORITY_INCOMPLETE_OR_AMBIGUOUS, ResilienceDomain.TRANSACTION, tx.siteId, "Disambiguate overloaded transaction method", "Frame lacked descriptor/bci across sibling methods.")
            TransactionCoverageState.SLICE_SINK_FAULTED_ONLY -> {
                val rationale = "Only sink fault was observed without root frame witness."
                rec(PRIORITY_UNCHECKED_OR_HAPPY_ONLY, ResilienceDomain.TRANSACTION, tx.siteId, "Verify fault delivery with tx root on stack", rationale)
            }
            TransactionCoverageState.EXERCISED_HAPPY_PATH_ONLY ->
                rec(PRIORITY_UNCHECKED_OR_HAPPY_ONLY, ResilienceDomain.TRANSACTION, tx.siteId, "Inject syscall faults in transaction test", "Transaction ran on happy path without fault injection.")
            TransactionCoverageState.UNEXERCISED ->
                rec(PRIORITY_UNEXERCISED_OR_UNRECORDED, ResilienceDomain.TRANSACTION, tx.siteId, "Add test exercising transaction boundary", "No recorded event matched ${tx.method}.")
            TransactionCoverageState.UNRECORDED ->
                rec(PRIORITY_UNEXERCISED_OR_UNRECORDED, ResilienceDomain.TRANSACTION, tx.siteId, "Record resilience events", "No event log files were provided.")
            TransactionCoverageState.FAULT_INJECTED_CLEAN -> null
        }

    private fun recommendConcurrency(site: ConcurrencySiteCoverage): ResilienceRecommendation? =
        if (site.hygieneTags.isNotEmpty() && site.state == ConcurrencyCoverageState.STATIC_ONLY) {
            val tags = site.hygieneTags.joinToString(",") { it.name }
            rec(PRIORITY_STATIC_HYGIENE, ResilienceDomain.CONCURRENCY, site.siteId, "Review concurrency hygiene tags", "Site carries tags=$tags (static-only).")
        } else {
            null
        }

    private fun recommendThreadCheck(
        kind: String,
        status: ThreadCheckStatus,
    ): ResilienceRecommendation? =
        when (status) {
            ThreadCheckStatus.LEAK_DETECTED ->
                rec(PRIORITY_VIOLATION_OR_LEAK, ResilienceDomain.THREAD_LEAK, "$kind-threads", "Fix detected $kind thread leak", "Suite reported $kind thread leak violation.")
            ThreadCheckStatus.INCOMPLETE_OVERFLOW ->
                rec(PRIORITY_INCOMPLETE_OR_AMBIGUOUS, ResilienceDomain.THREAD_LEAK, "$kind-threads", "Re-run to avoid event overflow", "Event log overflowed before $kind thread check completed.")
            ThreadCheckStatus.UNCHECKED ->
                rec(PRIORITY_UNCHECKED_OR_HAPPY_ONLY, ResilienceDomain.THREAD_LEAK, "$kind-threads", "Enable $kind thread leak check", "No scope enabled $kind thread leak verification.")
            ThreadCheckStatus.UNRECORDED ->
                rec(PRIORITY_UNEXERCISED_OR_UNRECORDED, ResilienceDomain.THREAD_LEAK, "$kind-threads", "Record resilience events", "No event log files were provided.")
            ThreadCheckStatus.CHECKED_CLEAN -> null
        }
}
