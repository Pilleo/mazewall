@file:Suppress("UseCheckNotNull")

package io.mazewall.profiler.jvmtiebpf.attribution

import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.profiler.jvmtiebpf.TierERetainedStateBudget
import io.mazewall.profiler.jvmtiebpf.daemon.UsdtProbeNote
import io.mazewall.profiler.jvmtiebpf.engine.TierEbpfEngine
import io.mazewall.profiler.jvmtiebpf.ringbuf.SyscallInvocationEvent
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong

internal enum class TierEEventReadiness { READY, TIMEOUT }

internal interface TierEEventSource : AutoCloseable {
    fun install(
        targetPid: Int,
        sessionTag: Int,
        options: TierEOptions,
    )

    fun attachMarker(
        targetPid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    )

    fun attachUsdtMarker(
        targetPid: Int,
        agentLibrary: Path,
        note: UsdtProbeNote,
    ) {
        attachMarker(targetPid, agentLibrary, note.fileOffset)
    }

    fun detachMarker() {}

    fun enableCaptureAdmission() {
        error("event source does not support all-target capture")
    }

    fun disableCaptureAdmission() {
        error("event source does not support all-target capture")
    }

    fun drainEvents(): List<SyscallInvocationEvent>

    fun drainEventsMeasured(): TierERingEventDrain = TierERingEventDrain(drainEvents())

    /** A readiness notification is only a scheduling hint and never proves producer closure. */
    fun awaitEvents(timeoutMillis: Int): TierEEventReadiness = TierEEventReadiness.TIMEOUT

    fun readLossCount(): Long

    fun readMarkerFailureCount(): Long

    fun readAmbientInactiveCount(): Long = 0L

    fun readExactAdmissionCount(): Long = 0L

    fun readAllTargetAdmittedCount(): Long = 0L

    fun readAllTargetSubmittedCount(): Long = 0L

    fun readMarkerDetachedCount(): Long = 0L

    fun readTaskStorageUnavailableCount(): Long = 0L

    fun readStaleMarkerGenerationCount(): Long = 0L

    fun readRecoveryInsertionFailureCount(): Long = 0L

    fun recoveryReader(): RecoveryMapReader? = null

    fun readContextMetrics(): Map<Long, Long> = emptyMap()

    fun readMarkerTransitionCount(): Long

    fun readLastMarkerPidTgid(): Long

    /** Waits for handlers admitted before marker detachment to leave the kernel program. */
    fun awaitSysEnterQuiescence(timeoutNanos: Long): Boolean = false

    fun exportBoundaryDiagnostics(
        producerClosed: Boolean,
        quiescent: Boolean,
    ) {}
}

private class NativeTierEEventSource(
    private val engine: TierEbpfEngine,
) : TierEEventSource {
    private var installedOptions: TierEOptions? = null

    override fun install(
        targetPid: Int,
        sessionTag: Int,
        options: TierEOptions,
    ) {
        engine.install(targetPid, sessionTag, options)
        installedOptions = options
    }

    override fun attachMarker(
        targetPid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) = engine.attachMarker(targetPid, agentLibrary, markerOffset)

    override fun attachUsdtMarker(
        targetPid: Int,
        agentLibrary: Path,
        note: UsdtProbeNote,
    ) = engine.attachUsdtMarker(targetPid, agentLibrary, note)

    override fun detachMarker() = engine.detachMarker()

    override fun enableCaptureAdmission() = engine.enableCaptureAdmission()

    override fun disableCaptureAdmission() = engine.disableCaptureAdmission()

    override fun drainEvents(): List<SyscallInvocationEvent> = engine.drainEvents()

    override fun drainEventsMeasured(): TierERingEventDrain = engine.drainEventsMeasured()

    override fun awaitEvents(timeoutMillis: Int): TierEEventReadiness = engine.awaitEvents(timeoutMillis)

    override fun readLossCount(): Long = engine.readLossCount()

    override fun readMarkerFailureCount(): Long = engine.readMarkerFailureCount()

    override fun readAmbientInactiveCount(): Long = engine.readAmbientInactiveCount()

    override fun readExactAdmissionCount(): Long = engine.readExactAdmissionCount()

    override fun readAllTargetAdmittedCount(): Long = engine.readAllTargetAdmittedCount()

    override fun readAllTargetSubmittedCount(): Long = engine.readAllTargetSubmittedCount()

    override fun readMarkerDetachedCount(): Long = engine.readMarkerDetachedCount()

    override fun readTaskStorageUnavailableCount(): Long = engine.readTaskStorageUnavailableCount()

    override fun readStaleMarkerGenerationCount(): Long = engine.readStaleMarkerGenerationCount()

    override fun readRecoveryInsertionFailureCount(): Long = engine.readRecoveryInsertionFailureCount()

    override fun recoveryReader(): RecoveryMapReader? {
        val options = installedOptions ?: return null
        if (options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) return null
        return RecoveryMapReader { cursor, maxEntries -> engine.scanRecoveryBatch(cursor, maxEntries) }
    }

    override fun readContextMetrics(): Map<Long, Long> = engine.readContextMetrics()

    override fun readMarkerTransitionCount(): Long = engine.readMarkerTransitionCount()

    override fun readLastMarkerPidTgid(): Long = engine.readLastMarkerPidTgid()

    override fun awaitSysEnterQuiescence(timeoutNanos: Long): Boolean = engine.awaitSysEnterQuiescence(timeoutNanos)

    override fun exportBoundaryDiagnostics(
        producerClosed: Boolean,
        quiescent: Boolean,
    ) = engine.exportBoundaryDiagnostics(producerClosed, quiescent)

    override fun close() = engine.close()
}

internal sealed interface TierESessionState {
    data object Collecting : TierESessionState

    data class Finished(
        val profile: TierEProfile,
    ) : TierESessionState

    data object Closed : TierESessionState
}

/**
 * Owns the supplied eBPF engine/event source and the collected immutable evidence.
 * [finish] freezes one cached result; [close] retires the source without reopening collection.
 * Callers must close this session even after finishing and must not separately close its source.
 */
internal class TierEProfilerSession internal constructor(
    private val source: TierEEventSource,
    private val processEpoch: Long,
    private val options: TierEOptions = TierEOptions(),
    private val definitionReader: (Path) -> AgentDefinitionFile.Contents = AgentDefinitionFile::read,
    private val dictionarySink: DictionaryBatchSink? = null,
    private val uniqueEdgeDecisionObserver: ((UniqueEdgeDecision) -> Unit)? = null,
    private val nanoTime: () -> Long = System::nanoTime,
    private val allocationCounter: TierEAllocationCounter = TierEAllocationCounter { TierEAllocationCounters.currentThreadAllocatedBytes() },
    private val selectiveDefinitionReader: (Path, Set<InvocationId>) -> AgentDefinitionFile.Contents = AgentDefinitionFile::readForInvocations,
    configuredSessionEpoch: SessionEpoch? = null,
) : AutoCloseable {
    public constructor(
        engine: TierEbpfEngine,
        processEpoch: Long,
        options: TierEOptions = TierEOptions(),
    ) : this(NativeTierEEventSource(engine), processEpoch, options)

    public constructor(
        engine: TierEbpfEngine,
        processEpoch: Long,
        options: TierEOptions,
        dictionarySink: DictionaryBatchSink,
    ) : this(NativeTierEEventSource(engine), processEpoch, options, AgentDefinitionFile::read, dictionarySink)

    /** Native-engine compatibility boundary for a session-bound dictionary sink. */
    public constructor(
        engine: TierEbpfEngine,
        processEpoch: Long,
        options: TierEOptions,
        dictionarySink: DictionaryBatchSink,
        configuredSessionEpoch: SessionEpoch,
    ) : this(
        NativeTierEEventSource(engine),
        processEpoch,
        options,
        AgentDefinitionFile::read,
        dictionarySink,
        configuredSessionEpoch = configuredSessionEpoch,
    )

    internal constructor(
        engine: TierEbpfEngine,
        processEpoch: Long,
        options: TierEOptions,
        uniqueEdgeDecisionObserver: ((UniqueEdgeDecision) -> Unit)?,
    ) : this(
        NativeTierEEventSource(engine),
        processEpoch,
        options,
        AgentDefinitionFile::read,
        null,
        uniqueEdgeDecisionObserver,
    )

    internal constructor(
        engine: TierEbpfEngine,
        processEpoch: Long,
        options: TierEOptions,
        configuredSessionEpoch: SessionEpoch,
    ) : this(
        NativeTierEEventSource(engine),
        processEpoch,
        options,
        configuredSessionEpoch = configuredSessionEpoch,
    )

    private val sessionEpoch = configuredSessionEpoch ?: SessionEpoch(NEXT_SESSION_EPOCH.incrementAndGet())
    private val processIncarnation = ProcessIncarnationId(processEpoch)
    private val retainedBudget = TierERetainedStateBudget(options.maxRetainedBytes)
    private val collector = AttributionCollector(
        options.emissionMode,
        options.maxPendingRecords,
        expectedProcessIncarnation = processIncarnation,
        maxRetainedBytes = options.maxRetainedBytes,
        readyTransferMode = options.readyTransferMode,
        knownJoinMode = options.knownJoinMode,
        uniqueEdgeDecisionObserver = uniqueEdgeDecisionObserver,
        allocationCounter = allocationCounter.takeIf { options.benchmarkAllocationAccounting },
        recoveryMode = options.coverageRecoveryMode,
    )
    private val dictionaryEncoder = dictionarySink?.let {
        StackDictionaryStreamEncoder(options.maxPendingRecords).also { encoder ->
            encoder.attachRetainedBudget(retainedBudget)
        }
    }
    private val dictionaryPublisher = dictionarySink?.let { sink ->
        DictionaryBatchPublisher(requireNotNull(dictionaryEncoder), sink) { batch ->
            batch.definitions.forEach { definition -> retain(collector.accept(definition)) }
        }
    }
    private val resolved = mutableListOf<ResolvedSyscall>()
    private var reportedKernelLosses = 0L
    private var reportedMarkerFailures = 0L
    private var reportedAmbientInactive = 0L
    private var state: TierESessionState = TierESessionState.Collecting
    private var sourceClosed = false
    private var terminalFailure: Throwable? = null
    private var lifecycle: TierESessionLifecycleState = TierESessionLifecycleState.RUNNING
    private var liveDefinitionFile: Path? = null
    private var nativeLiveSnapshotConsumer: TierENativeLiveSnapshotConsumer? = null
    private val liveKnownStackIds = mutableSetOf<StackTraceId>()
    private val liveDefinitionAdmission = SnapshotReplayAdmission()
    private var ringDrainNanos = 0L
    private var ringScanNanos = 0L
    private var ringPayloadSliceNanos = 0L
    private var ringDecodeNanos = 0L
    private var ringAppendNanos = 0L
    private var ringConsumerPublishNanos = 0L
    private var ringScannedRecords = 0L
    private var ringReadyRecords = 0L
    private var ringDrainBatches = 0L
    private var ringMaxBatchRecords = 0L
    private val ringDrainSizes = TierEDrainSizeAccumulator()
    private var retainedResultDrops = 0L
    private var kernelExactAdmissions = 0L
    private var kernelMarkerDetached = 0L
    private var kernelTaskStorageUnavailable = 0L
    private var kernelStaleMarkerGeneration = 0L
    private var ringReaderInitializationNanos = 0L
    private var collectorJoinNanos = 0L
    private var collectorPolls = 0L
    private var allocationMeasurementAvailable = false
    private var ringDrainAllocatedBytes = 0L
    private var collectorJoinAllocatedBytes = 0L
    private var observationConversionAllocatedBytes = 0L
    private var collectorResolutionAllocatedBytes = 0L
    private var batchFreezeAllocatedBytes = 0L
    private var lastTaskIdentity: TaskIdentity? = null
    private var attachedSessionTag: Int? = null
    private var attachedTargetPid: Int? = null
    private var recoveryScanner: CoverageRecoveryScanner? = null
    private var recoveryReader: TierERecoveryReader? = null
    private var recoveryQueueReserved = false
    private var recoveryClockClosed = false
    private val recoveredCoverage = mutableListOf<RecoveredCoverageEdge>()
    private val recoverySink = RecoveredEdgeSink { _: UniqueEdgeGate.Edge -> true }
    private val recoveryReceiptClock: TierECollectorClock? =
        if (options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) {
            null
        } else {
            if (source is NativeTierEEventSource) TierELinuxMonotonicClock() else TierECollectorClock(nanoTime)
        }
    private val discoveryLatency = CoverageDiscoveryLatency()
    private val seenRecoveryEdges = HashSet<UniqueEdgeGate.Edge>()
    private val pendingRecovery = LinkedHashMap<UniqueEdgeGate.Edge, CoverageCandidate>()
    private val recoveryOwnedNanos = LinkedHashMap<UniqueEdgeGate.Edge, Long>()
    private val recoveryDepsNanos = LinkedHashMap<UniqueEdgeGate.Edge, Long>()
    private var recoveryEntriesObserved: Long = 0
    private var recoveryInvalidCandidates: Long = 0
    private var recoveryShadowCompared: Long = 0
    private var recoveryMapFirst: Long = 0
    private var recoveryConfirmedRingLoss: Long = 0
    private var recoveryAckRetries: Long = 0
    private var recoveryScanBatches: Long = 0
    private var recoveryLastLatencyNanos: Long = 0
    private var recoveryMaxLatencyNanos: Long = 0
    private var recoveryDictionaryWaitingMaxNanos: Long = 0
    private var recoveryLastScanLatencyNanos: Long = 0
    private var recoveryFinalScanComplete: Boolean = true
    private var recoveryScanError: Boolean = false
    private var recoveryInsertionFailures: Long = 0

    init {
        require(sessionEpoch.value > 0) { "session epoch must be positive" }
        collector.attachRetainedBudget(retainedBudget)
    }

    /** Enables opt-in publication of definitions while the session is collecting. */
    @Synchronized
    public fun enableLiveDictionary(definitionFile: Path) {
        requireCollecting()
        check(dictionaryPublisher != null) { "live dictionary publication requires a dictionary sink" }
        liveDefinitionFile = definitionFile
    }

    /** Opt-in native MZSE prefix admission; the reader is bound to one trusted artifact. */
    @Synchronized
    internal fun enableNativeLiveSnapshots(reader: (Long) -> AgentDefinitionFile.Contents?) {
        requireCollecting()
        check(options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) { "native live admission requires hybrid recovery" }
        check(dictionaryPublisher == null && nativeLiveSnapshotConsumer == null) { "native live snapshot owner is already configured" }
        nativeLiveSnapshotConsumer = TierENativeLiveSnapshotConsumer(
            session = sessionEpoch,
            maxDefinitions = options.maxPendingRecords,
            budget = retainedBudget,
            read = reader,
            acceptStack = { retain(collector.accept(it)) },
            acceptInvocation = { retain(collector.accept(it)) },
            onAgentLoss = collector::recordLoss,
            onFailure = { failure ->
                collector.recordDictionaryConflict()
                recoveryScanError = true
                if (options.benchmarkPhases) System.err.println("tier-e-native-live-admission-failed: ${failure.message ?: failure.javaClass.simpleName}")
            },
            nowNanos = nanoTime,
        )
    }

    internal fun nativeLivePublicationCount(): Long = nativeLiveSnapshotConsumer?.publicationCount ?: 0L

    @Synchronized
    public fun installAndAttach(
        targetPid: Int,
        sessionTag: Int,
        agentLibrary: Path,
        markerOffset: Long,
        usdtNote: UsdtProbeNote? = null,
    ) {
        requireCollecting()
        lifecycle = TierESessionLifecycleState.ATTACHING
        source.install(targetPid, sessionTag, options)
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            require(sessionEpoch.value == sessionTag.toLong()) { "recovery session epoch must match the kernel session tag" }
        }
        attachedSessionTag = sessionTag
        attachedTargetPid = targetPid
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            val reader = requireNotNull(source.recoveryReader()) {
                "coverage recovery requires a session-bound retained-edge map"
            }
            recoveryScanner = CoverageRecoveryScanner(reader, nanoTime = nanoTime)
        }
        if (usdtNote == null) {
            source.attachMarker(targetPid, agentLibrary, markerOffset)
        } else {
            source.attachUsdtMarker(targetPid, agentLibrary, usdtNote)
        }
        recoveryScanner?.let { scanner ->
            check(retainedBudget.tryReserve(TierERetainedStateBudget.Category.RECOVERY_SCAN_BUFFERS, RECOVERY_QUEUE_BYTES)) {
                "insufficient collector retention for bounded recovery scan queue"
            }
            recoveryQueueReserved = true
            recoveryReader = TierERecoveryReader(scanner).also { it.start() }
        }
        lifecycle = TierESessionLifecycleState.RUNNING
    }

    /** Non-blocking drain suitable for a dedicated collector thread. */
    @Synchronized
    public fun poll(): List<ResolvedSyscall> = pollOutcome().resolved

    @Synchronized
    internal fun awaitEvents(timeoutMillis: Int): TierEEventReadiness {
        requireCollecting()
        return source.awaitEvents(timeoutMillis)
    }

    /** Internal drain outcome so collector pacing follows actual ring activity, not join timing. */
    @Synchronized
    internal fun pollOutcome(receiptClock: TierECollectorClock? = null): TierECollectorPoll {
        requireCollecting()
        val events = if (options.benchmarkPhases) {
            val allocationBefore = allocationBeforePhase()
            val started = nanoTime()
            source
                .drainEventsMeasured()
                .also { drained ->
                ringDrainNanos += nanoTime() - started
                ringScanNanos += drained.metrics.scanNanos
                ringPayloadSliceNanos += drained.metrics.payloadSliceNanos
                ringDecodeNanos += drained.metrics.decodeNanos
                ringAppendNanos += drained.metrics.appendNanos
                ringConsumerPublishNanos += drained.metrics.consumerPublishNanos
                ringScannedRecords += drained.metrics.scannedRecords
                // The production reader deliberately has no per-record clocks. Every returned
                // event is an owned READY record, so this denominator is exact without adding
                // measurement work to the record loop.
                ringReadyRecords += drained.events.size
                if (drained.events.isNotEmpty()) {
                    ringDrainBatches++
                    ringMaxBatchRecords = maxOf(ringMaxBatchRecords, drained.events.size.toLong())
                    ringDrainSizes.record(drained.events.size)
                }
                ringReaderInitializationNanos += drained.metrics.readerInitializationNanos
            }.events
                .also {
                val allocated = allocationDelta(allocationBefore)
                if (allocated != TierEAllocationCounters.UNAVAILABLE) ringDrainAllocatedBytes += allocated
            }
        } else {
            source.drainEvents()
        }
        val receiptNanos = receiptClock?.nowNanos()
        val receiptAgesNanos = receiptNanos?.let { receipt ->
            events
                .mapNotNull { event ->
                event.ktimeNs
                    .takeIf { it <= Long.MAX_VALUE.toULong() }
                    ?.toLong()
                    ?.let { eventTime -> (receipt - eventTime).takeIf { it >= 0L } }
            }.toLongArray()
        } ?: LongArray(0)
        val batch = if (options.benchmarkPhases) {
            val allocationBefore = allocationBeforePhase()
            val started = nanoTime()
            resolveDrainedEvents(events)
                .also {
                collectorJoinNanos += nanoTime() - started
                collectorPolls++
            }.also {
                val allocated = allocationDelta(allocationBefore)
                if (allocated != TierEAllocationCounters.UNAVAILABLE) collectorJoinAllocatedBytes += allocated
            }
        } else {
            resolveDrainedEvents(events)
        }
        val retainedSnapshot = if (options.benchmarkPhases) {
            val allocationBefore = allocationBeforePhase()
            retain(batch)
            java.util.List.copyOf(batch).also {
                val allocated = allocationDelta(allocationBefore)
                if (allocated != TierEAllocationCounters.UNAVAILABLE) batchFreezeAllocatedBytes += allocated
            }
        } else {
            retain(batch)
            java.util.List.copyOf(batch)
        }
        refreshLossCounters()
        publishLiveDefinitions()
        nativeLiveSnapshotConsumer?.poll()
        pollRecovery()
        return TierECollectorPoll(retainedSnapshot, events.size, receiptAgesNanos)
    }

    /**
     * Runs one scheduled retained-edge sweep behind the serialized collector boundary.
     * Live sweeps are eventually consistent; candidates whose definitions have not
     * arrived stay pending within the collector budget and are retried later.
     */
    private fun pollRecovery() {
        val reader = recoveryReader ?: return
        if (reader.failed) recoveryScanError = true
        recoveryLastScanLatencyNanos = recoveryScanner?.lastLatencyNanos ?: recoveryLastScanLatencyNanos
        for (page in reader.takeReady()) {
            recoveryScanBatches++
            for (entry in page) ingestRecoveryEntry(entry)
        }
        if (pendingRecovery.isNotEmpty()) {
            for (candidate in pendingRecovery.values.toList()) settleRecoveryCandidate(candidate)
        }
        publishRecoveryEvidence()
    }

    private fun ingestRecoveryEntry(entry: RecoveryMapEntry) {
        val tag = attachedSessionTag
        if (tag == null || decodeRecoveryKey(entry.key).sessionEpoch != sessionEpoch.value) {
            recoveryInvalidCandidates++
        } else {
            val candidate = entry.toCandidate(sessionEpoch, ProcessIncarnation(processEpoch))
            if (candidate == null || candidate.tgid != attachedTargetPid || candidate.captureFlags and 1.inv() != 0) {
                recoveryInvalidCandidates++
            } else {
                admitRecoveryCandidate(candidate)
            }
        }
    }

    private fun admitRecoveryCandidate(candidate: CoverageCandidate) {
        val edge = candidate.edge()
        when {
            edge in seenRecoveryEdges -> Unit
            !retainedBudget.tryReserve(TierERetainedStateBudget.Category.RECOVERY_CANDIDATES, RECOVERY_CANDIDATE_BYTES) -> recoveryScanError = true
            else -> {
                seenRecoveryEdges.add(edge)
                recoveryEntriesObserved++
                recoveryOwnedNanos.putIfAbsent(edge, requireNotNull(recoveryReceiptClock).nowNanos())
                settleRecoveryCandidate(candidate)
            }
        }
    }

    private fun settleRecoveryCandidate(candidate: CoverageCandidate) {
        when (
            val validation =
                collector.validateCoverageCandidate(candidate, sessionEpoch, ProcessIncarnation(processEpoch))
        ) {
            is CoverageRecoveryValidator.Result.Valid -> {
                recoveryDepsNanos.putIfAbsent(candidate.edge(), requireNotNull(recoveryReceiptClock).nowNanos())
                if (options.coverageRecoveryMode == CoverageRecoveryMode.SHADOW) {
                    recoveryShadowCompared++
                    pendingRecovery.remove(candidate.edge())
                    return
                }
                settleRecoveredEdge(candidate.edge(), candidate, validation.stack)
            }
            is CoverageRecoveryValidator.Result.Invalid -> {
                when (validation.reason) {
                    CoverageRecoveryValidator.Reason.UNKNOWN_INVOCATION,
                    CoverageRecoveryValidator.Reason.UNKNOWN_STACK,
                    -> retainPendingRecovery(candidate)
                    CoverageRecoveryValidator.Reason.SESSION_MISMATCH,
                    CoverageRecoveryValidator.Reason.INCARNATION_MISMATCH,
                    CoverageRecoveryValidator.Reason.STACK_MISMATCH,
                    CoverageRecoveryValidator.Reason.CAPTURE_FAILED,
                    CoverageRecoveryValidator.Reason.STALE_DEFINITION,
                    -> recoveryInvalidCandidates++
                }
            }
        }
    }

    private fun settleRecoveredEdge(
        edge: UniqueEdgeGate.Edge,
        candidate: CoverageCandidate,
        stack: StackDefinition,
    ) {
        if (collector.isEdgeAcknowledged(edge)) {
            pendingRecovery.remove(edge)
        } else {
            val token = collector.proposeRecoveredCoverage(edge)
            if (token != null) {
                val retained = try {
                    recoverySink.retain(edge)
                } catch (_: Exception) {
                    false
                }
                when {
                    !retained -> {
                        recoveryAckRetries++
                        retainPendingRecovery(candidate)
                    }
                    !retainedBudget.tryReserve(TierERetainedStateBudget.Category.RECOVERED_COVERAGE, RECOVERED_EDGE_BYTES) -> {
                        recoveryScanError = true
                        retainPendingRecovery(candidate)
                    }
                    else -> commitRecoveredEdge(edge, candidate, stack, token)
                }
            }
        }
    }

    private fun commitRecoveredEdge(
        edge: UniqueEdgeGate.Edge,
        candidate: CoverageCandidate,
        stack: StackDefinition,
        token: EmissionToken,
    ) {
        // Retain the actual definition-complete edge before acknowledging the
        // opaque token. The benchmark manifest consumes this immutable output.
        recoveredCoverage.add(RecoveredCoverageEdge(candidate, stack))
        collector.acknowledgeRecoveredCoverage(token)
        pendingRecovery.remove(edge)
        val owned = recoveryOwnedNanos.remove(edge)
        val deps = recoveryDepsNanos.remove(edge)
        if (owned != null && deps != null) {
            val acknowledgedAt = requireNotNull(recoveryReceiptClock).nowNanos()
            val latency = acknowledgedAt - maxOf(candidate.observedKtimeNanos, deps)
            if (latency >= 0) {
                recoveryLastLatencyNanos = latency
                recoveryMaxLatencyNanos = maxOf(recoveryMaxLatencyNanos, latency)
                discoveryLatency.record(latency)
            }
            recoveryDictionaryWaitingMaxNanos = maxOf(recoveryDictionaryWaitingMaxNanos, (deps - candidate.observedKtimeNanos).coerceAtLeast(0))
        }
        recoveryMapFirst++
        if (options.benchmarkDropRingSyscallNumber == edge.syscallNumber) recoveryConfirmedRingLoss++
    }

    private fun retainPendingRecovery(candidate: CoverageCandidate) {
        val edge = candidate.edge()
        if (collector.isEdgeAcknowledged(edge)) return
        if (pendingRecovery.size >= options.coverageRecoveryMapCapacity) {
            recoveryScanError = true
            return
        }
        pendingRecovery[edge] = candidate
    }

    private fun publishRecoveryEvidence() {
        if (options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) return
        val insertionFailures =
            if (sourceClosed) {
                recoveryInsertionFailures
            } else {
                try {
                source.readRecoveryInsertionFailureCount().also { recoveryInsertionFailures = it }
            } catch (_: Exception) {
                recoveryScanError = true
                recoveryInsertionFailures
            }
            }
        if (!recoveryCompleteState(insertionFailures) && sourceClosed && options.benchmarkPhases) {
            System.out.println(
                "tier-e-recovery-diagnostic: scan_error=$recoveryScanError " +
                    "final_scan_complete=$recoveryFinalScanComplete insertion_failures=$insertionFailures " +
                    "invalid_candidates=$recoveryInvalidCandidates pending=${pendingRecovery.size}",
            )
        }
        collector.recordRecoveryEvidence(
            CoverageRecoveryEvidence(
                mapCapacity = options.coverageRecoveryMapCapacity,
                entriesObserved = recoveryEntriesObserved,
                insertionFailures = insertionFailures,
                pendingCandidates = pendingRecovery.size.toLong(),
                recoveredEdges = recoveredCoverage.size.toLong(),
                acknowledgementRetries = recoveryAckRetries,
                scanBatches = recoveryScanBatches,
                overdueSweeps = recoveryScanner?.overdueSweeps ?: 0,
                lastScanLatencyNanos = recoveryLastScanLatencyNanos,
                mapFirstAcknowledgedEdges = recoveryMapFirst,
                confirmedRingLossRecoveries = recoveryConfirmedRingLoss,
                lastRecoveryLatencyNanos = recoveryLastLatencyNanos,
                maxRecoveryLatencyNanos = recoveryMaxLatencyNanos,
                invalidCandidates = recoveryInvalidCandidates,
                recoveryVerdict = if (recoveryCompleteState(insertionFailures)) "COMPLETE" else "INCOMPLETE",
                discoverySamples = discoveryLatency.sampleCount(),
                discoveryP99UpperNanos = discoveryLatency.p99UpperNanos(),
                dictionaryWaitingMaxNanos = recoveryDictionaryWaitingMaxNanos,
                nativeLivePublications = nativeLivePublicationCount(),
                collectorRetainedPeakBytes = retainedBudget.peakUsedBytes(),
            ),
        )
    }

    /**
     * Runs the exclusive final scan while the source is still open. Live scanning
     * stops first: the scanner takes no further sweeps after this call.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun finishRecoveryScan(): List<RecoveryMapEntry> {
        val scanner = recoveryScanner
        return if (scanner == null) {
            emptyList()
        } else {
            if (recoveryReader == null) recoveryFinalScanComplete = false else stopRecoveryReader()
            pollRecovery()
            recoveryReader = null
            if (recoveryQueueReserved) {
                retainedBudget.release(TierERetainedStateBudget.Category.RECOVERY_SCAN_BUFFERS, RECOVERY_QUEUE_BYTES)
                recoveryQueueReserved = false
            }
            recoveryScanner = null
            when {
                !recoveryFinalScanComplete -> emptyList()
                !retainedBudget.tryReserve(TierERetainedStateBudget.Category.RECOVERY_SCAN_BUFFERS, FINAL_SCAN_BYTES) -> {
                    recoveryFinalScanComplete = false
                    emptyList()
                }
                else -> try {
                    val sweep = scanner.scanFinal(options.coverageRecoveryMapCapacity)
                    recoveryScanBatches++
                    recoveryLastScanLatencyNanos = sweep.latencyNanos
                    sweep.entries
                } catch (cause: Exception) {
                    if (options.benchmarkPhases) {
                        System.err.println("tier-e-recovery-final-scan-failure: ${cause.javaClass.simpleName}: ${cause.message ?: "no detail"}")
                    }
                    recoveryFinalScanComplete = false
                    emptyList()
                } finally {
                    retainedBudget.release(TierERetainedStateBudget.Category.RECOVERY_SCAN_BUFFERS, FINAL_SCAN_BYTES)
                }
            }
        }
    }

    /** Settles final-scan and pending candidates after dictionary definitions arrive. */
    private fun settleRecoveryEntries(entries: List<RecoveryMapEntry>) {
        if (options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) return
        for (entry in entries) ingestRecoveryEntry(entry)
        if (pendingRecovery.isNotEmpty()) {
            for (candidate in pendingRecovery.values.toList()) settleRecoveryCandidate(candidate)
        }
        publishRecoveryEvidence()
    }

    /** Bounded-domain recovery verdict; ring and event-history verdicts stay authoritative. */
    internal fun recoveryComplete(): Boolean {
        if (options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) return true
        return recoveryCompleteState(recoveryInsertionFailures)
    }

    private fun recoveryCompleteState(insertionFailures: Long): Boolean {
        return !recoveryScanError &&
            recoveryFinalScanComplete &&
            insertionFailures == 0L &&
            recoveryInvalidCandidates == 0L &&
            pendingRecovery.isEmpty()
    }

    /** Preserves event order while avoiding the intermediate collections created by [Iterable.flatMap]. */
    private fun resolveDrainedEvents(events: List<SyscallInvocationEvent>): List<ResolvedSyscall> {
        if (events.isEmpty()) return emptyList()
        val resolved = ArrayList<ResolvedSyscall>(events.size)
        for (event in events) {
            val conversionAllocationBefore = allocationBeforePhase()
            val observation = event.toAttribution(taskIdentityFor(event.tid.toInt()), options.ownedArgumentStorage)
            val conversionAllocated = allocationDelta(conversionAllocationBefore)
            if (conversionAllocated != TierEAllocationCounters.UNAVAILABLE) observationConversionAllocatedBytes += conversionAllocated
            val resolutionAllocationBefore = allocationBeforePhase()
            if (options.collectorResultMode == TierECollectorResultMode.APPEND_TARGET) {
                collector.acceptInto(observation, resolved)
            } else {
                resolved.addAll(collector.accept(observation))
            }
            val resolutionAllocated = allocationDelta(resolutionAllocationBefore)
            if (resolutionAllocated != TierEAllocationCounters.UNAVAILABLE) collectorResolutionAllocatedBytes += resolutionAllocated
        }
        return resolved
    }

    @Synchronized
    internal fun benchmarkPhaseMetrics(): TierECollectorPhaseMetrics {
        val pendingDrops = collector.pendingObservationDropMetrics()
        val drainSizes = ringDrainSizes.snapshot()
        return TierECollectorPhaseMetrics(
        ringDrainNanos = ringDrainNanos,
        ringScanNanos = ringScanNanos,
        ringPayloadSliceNanos = ringPayloadSliceNanos,
        ringDecodeNanos = ringDecodeNanos,
        ringAppendNanos = ringAppendNanos,
        ringConsumerPublishNanos = ringConsumerPublishNanos,
        ringScannedRecords = ringScannedRecords,
        ringReadyRecords = ringReadyRecords,
        ringBatches = ringDrainBatches,
        ringMaxBatchRecords = ringMaxBatchRecords,
        ringDrainP50UpperRecords = drainSizes.p50UpperRecords,
        ringDrainP95UpperRecords = drainSizes.p95UpperRecords,
        ringDrainP99UpperRecords = drainSizes.p99UpperRecords,
            kernelRingLosses = reportedKernelLosses,
            retainedResultDrops = retainedResultDrops,
            pendingObservationBudgetDrops = pendingDrops.budgetDrops,
            pendingObservationQueueDrops = pendingDrops.queueDrops,
            kernelExactAdmissions = kernelExactAdmissions,
            kernelMarkerDetached = kernelMarkerDetached,
            kernelTaskStorageUnavailable = kernelTaskStorageUnavailable,
            kernelStaleMarkerGeneration = kernelStaleMarkerGeneration,
        ringReaderInitializationNanos = ringReaderInitializationNanos,
        collectorJoinNanos = collectorJoinNanos,
        polls = collectorPolls,
        allocationMeasurementAvailable = allocationMeasurementAvailable,
        ringDrainAllocatedBytes = ringDrainAllocatedBytes,
        collectorJoinAllocatedBytes = collectorJoinAllocatedBytes,
        observationConversionAllocatedBytes = observationConversionAllocatedBytes,
        collectorResolutionAllocatedBytes = collectorResolutionAllocatedBytes,
        resolvedEvidenceAllocatedBytes = collector.resolvedEvidenceAllocatedBytes(),
        joinerEnqueueAllocatedBytes = collector.joinerAllocationBreakdown().enqueueBytes,
        joinerTakeReadyAllocatedBytes = collector.joinerAllocationBreakdown().takeReadyBytes,
        uniqueEdgeGateAllocatedBytes = collector.uniqueEdgeAllocationBreakdown().gateCheckBytes,
        uniqueEdgeSuppressionDiagnosticAllocatedBytes = collector.uniqueEdgeAllocationBreakdown().suppressionDiagnosticBytes,
        uniqueEdgeCandidateOwnershipAllocatedBytes = collector.uniqueEdgeAllocationBreakdown().candidateOwnershipBytes,
        uniqueEdgeCandidateDiagnosticAllocatedBytes = collector.uniqueEdgeAllocationBreakdown().candidateDiagnosticBytes,
        batchFreezeAllocatedBytes = batchFreezeAllocatedBytes,
        )
    }

    private fun allocationBeforePhase(): Long = if (options.benchmarkAllocationAccounting) allocationCounter.currentThreadAllocatedBytes() else TierEAllocationCounters.UNAVAILABLE

    private fun allocationDelta(before: Long): Long {
        if (before == TierEAllocationCounters.UNAVAILABLE) return TierEAllocationCounters.UNAVAILABLE
        val after = allocationCounter.currentThreadAllocatedBytes()
        if (after == TierEAllocationCounters.UNAVAILABLE || after < before) return TierEAllocationCounters.UNAVAILABLE
        allocationMeasurementAvailable = true
        return after - before
    }

    /**
     * Completes delayed ID resolution once, then returns the same immutable result.
     *
     * [producerClosed] is an externally proven producer-quiescence fact, not an inference from
     * an empty ring drain. It defaults to false so a caller cannot accidentally publish a
     * complete terminal verdict while native scopes may still be producing observations.
     */
    @Synchronized
    public fun finish(
        definitionFile: Path,
        producerClosed: Boolean = false,
    ): TierEProfile =
        when (val current = state) {
            TierESessionState.Collecting -> finishCollecting(producerClosed) { pendingInvocationIds ->
                readDefinitions(definitionFile, pendingInvocationIds)
            }
            is TierESessionState.Finished -> current.profile
            TierESessionState.Closed -> error("Tier E profiler session is closed")
        }

    /** Finishes from contents already read through an integration-owned trusted descriptor. */
    @Synchronized
    internal fun finish(
        definitions: AgentDefinitionFile.Contents,
        producerClosed: Boolean,
    ): TierEProfile =
        when (val current = state) {
            TierESessionState.Collecting -> finishCollecting(producerClosed) { definitions }
            is TierESessionState.Finished -> current.profile
            TierESessionState.Closed -> error("Tier E profiler session is closed")
        }

    @Synchronized
    public fun markerTransitionCount(): Long {
        check(state != TierESessionState.Closed) { "Tier E profiler session is closed" }
        return source.readMarkerTransitionCount()
    }

    /** Declared native capture scope, separate from observed attribution and evidence completeness. */
    internal fun captureProfile(): TierECaptureProfile = options.captureProfile

    /** Typed identity used to reject a definition artifact from another live session. */
    internal fun currentSessionEpoch(): SessionEpoch = sessionEpoch

    /** Collector ownership may start only while this session can still accept owned ring records. */
    @Synchronized
    internal fun isCollectorStartable(): Boolean = state == TierESessionState.Collecting && lifecycle == TierESessionLifecycleState.RUNNING

    /** Detaches marker admission while keeping the syscall observer alive. */
    @Synchronized
    public fun detachMarker() {
        requireCollecting()
        check(lifecycle == TierESessionLifecycleState.RUNNING) { "attribution lifecycle is not running" }
        source.detachMarker()
        collector.invalidateAttribution()
    }

    /** Called only after the collector is running; the workload remains gated until this succeeds. */
    @Synchronized
    public fun enableCaptureAdmission() {
        requireCollecting()
        check(options.allTargetCapture && lifecycle == TierESessionLifecycleState.RUNNING) {
            "all-target capture admission requires a running opt-in session"
        }
        source.enableCaptureAdmission()
    }

    /** Returns the monotonic kernel-active observation total at a lifecycle boundary. */
    public fun kernelActiveObservationCount(): Long = source.readContextMetrics().values.fold(0L, Math::addExact)

    /** Reattaches a marker only as an explicit validated attribution re-entry. */
    @Synchronized
    public fun reattachMarker(
        targetPid: Int,
        agentLibrary: Path,
        markerOffset: Long,
        usdtNote: UsdtProbeNote? = null,
    ) {
        requireCollecting()
        check(lifecycle == TierESessionLifecycleState.RUNNING) { "attribution lifecycle is not running" }
        if (usdtNote == null) {
            source.attachMarker(targetPid, agentLibrary, markerOffset)
        } else {
            source.attachUsdtMarker(targetPid, agentLibrary, usdtNote)
        }
        collector.validateAttributionReentry()
    }

    @Synchronized
    public fun lastMarkerPidTgid(): Long {
        check(state != TierESessionState.Closed) { "Tier E profiler session is closed" }
        return source.readLastMarkerPidTgid()
    }

    /** Records an upstream capture-domain limitation without fabricating a syscall event. */
    @Synchronized
    public fun recordCaptureDomainEvent(event: CaptureDomainEvent) {
        requireCollecting()
        collector.recordCaptureDomainEvent(event)
    }

    @Synchronized
    override fun close() {
        if (state == TierESessionState.Closed) return
        lifecycle = TierESessionLifecycleState.CLOSING
        try {
            retireSessionResources(::closeSource, ::closeRecoveryClock)
            state = TierESessionState.Closed
        } finally {
            lifecycle = TierESessionLifecycleState.DEAD
        }
    }

    @Suppress("TooGenericExceptionCaught") // Finalization failure is immutable; cleanup cannot turn it into success.
    private fun finishCollecting(
        producerClosed: Boolean,
        definitionSupplier: (Set<InvocationId>?) -> AgentDefinitionFile.Contents,
    ): TierEProfile {
        terminalFailure?.let { throw it }
        check(lifecycle != TierESessionLifecycleState.DEAD) { "Tier E profiler session is dead" }
        return try {
            finishCollectingOnce(producerClosed, definitionSupplier)
        } catch (cause: Throwable) {
            failFinalization(cause)
        }
    }

    private fun failFinalization(cause: Throwable): Nothing {
        terminalFailure = cause
        lifecycle = TierESessionLifecycleState.DEAD
        if (cause is InterruptedException) Thread.currentThread().interrupt()
        throw cause
    }

    private fun finishCollectingOnce(
        producerClosed: Boolean,
        definitionSupplier: (Set<InvocationId>?) -> AgentDefinitionFile.Contents,
    ): TierEProfile {
        lifecycle = TierESessionLifecycleState.CLOSING
        val quiescent = quiesceAndDrain(producerClosed)
        source.exportBoundaryDiagnostics(producerClosed, quiescent)
        val recoveryRaw = if (producerClosed && quiescent) {
            finishRecoveryScan()
        } else {
            if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) recoveryFinalScanComplete = false
            emptyList()
        }
        for (entry in recoveryRaw) ingestRecoveryEntry(entry)
        val reconciliation = collectTerminalKernelCounters()
        val allTargetAdmitted = if (options.allTargetCapture) source.readAllTargetAdmittedCount() else null
        val allTargetSubmitted = if (options.allTargetCapture) source.readAllTargetSubmittedCount() else null
        closeSource()
        val definitions = admitTerminalDefinitions(definitionSupplier)
        checkV2DefinitionAdmission(definitions, reconciliation)
        settleRecoveryEntries(emptyList())
        collector.recordReconciliation(
            reconciliation.copy(
                admittedInvocations = definitions.invocations.size.toLong(),
                exactInvocations = definitions.invocations.count { it.captureFailure == null }.toLong(),
                failedInvocations = definitions.invocations.count { it.captureFailure != null }.toLong(),
            ),
        )
        retain(collector.finish())
        val profile = TierEProfile(
            resolved,
            collector.integrity.copy(
                publicationMetrics = dictionaryPublisher?.metrics ?: SnapshotPublicationMetrics(),
                markerStateUnavailableObservations = if (options.allTargetCapture) reportedMarkerFailures else 0L,
                allTargetAdmittedCount = allTargetAdmitted,
                allTargetSubmittedCount = allTargetSubmitted,
            ),
            recoveredCoverage,
        )
        closeRecoveryClock()
        state = TierESessionState.Finished(profile)
        lifecycle = TierESessionLifecycleState.DEAD
        return profile
    }

    private fun quiesceAndDrain(producerClosed: Boolean): Boolean {
        // Stop marker admission before the final drain. A caller that cannot prove producer
        // closure must leave a durable lifecycle invalidation rather than treating an empty
        // ring as a producer barrier.
        if (options.allTargetCapture) source.disableCaptureAdmission()
        source.detachMarker()
        val quiescent =
            if (!options.allTargetCapture && options.coverageRecoveryMode == CoverageRecoveryMode.DISABLED) {
                producerClosed || source.awaitSysEnterQuiescence(TERMINAL_QUIESCENCE_TIMEOUT_NANOS)
            } else {
                source.awaitSysEnterQuiescence(TERMINAL_QUIESCENCE_TIMEOUT_NANOS)
            }
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED && options.benchmarkPhases) {
            System.out.println("tier-e-recovery-barrier: producer_closed=$producerClosed quiescent=$quiescent")
        }
        // The counter proves that the detached BPF program cannot append an
        // already-admitted ring record after this drain. It does not prove the
        // native agent has stopped producing future definitions, so it cannot
        // replace the caller's independent producer-closure proof.
        if (!producerClosed || !quiescent) collector.invalidateAttribution()
        try {
            poll()
        } catch (_: Exception) {
            // A terminal drain failure cannot become a complete profile. Preserve every result
            // already retained, but account for the unread tail before closing the source.
            collector.recordLoss()
            collector.invalidateAttribution()
        }
        return quiescent
    }

    private fun collectTerminalKernelCounters(): TierEReconciliation {
        val reconciliation = TierEReconciliation(
            admittedInvocations = 0L,
            exactInvocations = 0L,
            failedInvocations = 0L,
            kernelActiveObservations = source.readContextMetrics().values.fold(0L, Math::addExact),
            markerTransitions = source.readMarkerTransitionCount(),
        )
        kernelExactAdmissions = source.readExactAdmissionCount()
        kernelMarkerDetached = source.readMarkerDetachedCount()
        kernelTaskStorageUnavailable = source.readTaskStorageUnavailableCount()
        kernelStaleMarkerGeneration = source.readStaleMarkerGenerationCount()
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            recoveryInsertionFailures = source.readRecoveryInsertionFailureCount()
        }
        if (options.benchmarkPhases && options.markerVersion == MarkerVersion.V2) {
            System.out.println(
                "tier-e-v2-diagnostic: exact_admissions=$kernelExactAdmissions " +
                    "marker_detached=$kernelMarkerDetached " +
                    "task_storage_unavailable=$kernelTaskStorageUnavailable " +
                    "stale_marker_generation=$kernelStaleMarkerGeneration",
            )
        }
        return reconciliation
    }

    private fun admitTerminalDefinitions(definitionSupplier: (Set<InvocationId>?) -> AgentDefinitionFile.Contents): AgentDefinitionFile.Contents {
        val definitions = try {
            definitionSupplier(
                collector.pendingInvocationIds() + pendingRecovery.values.map { it.invocationId },
            )
        } catch (_: Exception) {
            collector.recordDictionaryConflict()
            AgentDefinitionFile.Contents(emptyList(), emptyList(), 0)
        }
        recordTerminalAgentLosses(definitions.agentLosses)
        collector.recordVirtualPinnedIntervals(definitions.virtualPinnedScopes, definitions.virtualPinnedNanos)
        if (dictionaryPublisher == null) {
            definitions.stacks.forEach { retain(collector.accept(it)) }
        } else {
            definitions.stacks
                .filter(::admitLiveStack)
                .forEach { requireNotNull(dictionaryEncoder).enqueue(it) }
            while (requireNotNull(dictionaryEncoder).pendingCount > 0) {
                if (dictionaryPublisher.publishAvailable(options.maxPendingRecords) != DictionaryPublicationStatus.COMMITTED) break
            }
            dictionaryPublisher.terminate()
            collector.recordDictionaryTransport(dictionaryPublisher.transportEvidence)
        }
        definitions.invocations.forEach { retain(collector.accept(it)) }
        return definitions
    }

    private fun checkV2DefinitionAdmission(
        definitions: AgentDefinitionFile.Contents,
        reconciliation: TierEReconciliation,
    ) {
        if (options.markerVersion == MarkerVersion.V2 &&
            definitions.invocations.any { it.captureFailure == null } &&
            (reconciliation.markerTransitions == 0L || kernelExactAdmissions == 0L)
        ) {
            // A configured v2 producer with admitted native definitions but
            // no v2 kernel admission cannot claim successful attachment or
            // exact recovery (for example, a target still emitting v1).
            collector.invalidateAttribution()
            recoveryScanError = true
        }
    }

    private fun recordTerminalAgentLosses(totalLosses: Long) {
        val liveLosses = nativeLiveSnapshotConsumer?.accountedAgentLosses ?: 0L
        if (totalLosses < liveLosses) {
            collector.recordDictionaryConflict()
        } else if (totalLosses > liveLosses) {
            collector.recordLoss(totalLosses - liveLosses)
        }
    }

    private fun closeSource() {
        if (sourceClosed) return
        recoveryReader?.let {
            stopRecoveryReader()
            recoveryReader = null
            recoveryScanner = null
        }
        if (recoveryQueueReserved) {
            retainedBudget.release(TierERetainedStateBudget.Category.RECOVERY_SCAN_BUFFERS, RECOVERY_QUEUE_BYTES)
            recoveryQueueReserved = false
        }
        source.close()
        sourceClosed = true
    }

    private fun stopRecoveryReader() {
        requireNotNull(recoveryReader).stopForRetirement {
            recoveryScanError = true
            recoveryFinalScanComplete = false
        }
    }

    private fun closeRecoveryClock() {
        if (recoveryClockClosed) return
        (recoveryReceiptClock as? AutoCloseable)?.close()
        recoveryClockClosed = true
    }

    private fun readDefinitions(
        definitionFile: Path,
        pendingInvocationIds: Set<InvocationId>? = null,
    ): AgentDefinitionFile.Contents =
        (
            if (pendingInvocationIds.isNullOrEmpty()) {
            definitionReader(definitionFile)
        } else {
            selectiveDefinitionReader(definitionFile, pendingInvocationIds)
        }
        ).also { definitions ->
            definitions.publication?.sessionEpoch?.let { publicationSession ->
                check(publicationSession == sessionEpoch) {
                    "definition publication belongs to session $publicationSession, expected $sessionEpoch"
                }
            }
        }

    private fun publishLiveDefinitions() {
        val definitionFile = liveDefinitionFile ?: return
        val publisher = dictionaryPublisher ?: return
        val encoder = requireNotNull(dictionaryEncoder)
        val definitions = readDefinitions(definitionFile)
        definitions.stacks
            .filter(::admitLiveStack)
            .forEach(encoder::enqueue)
        while (encoder.pendingCount > 0) {
            if (publisher.publishAvailable(options.maxPendingRecords) != DictionaryPublicationStatus.COMMITTED) break
        }
    }

    private fun admitLiveStack(definition: StackDefinition): Boolean =
        when (liveDefinitionAdmission.admit(definition)) {
            DefinitionAdmission.NEW -> liveKnownStackIds.add(definition.stackTraceId)
            DefinitionAdmission.DUPLICATE_IDENTICAL -> false
            DefinitionAdmission.CONFLICTING -> {
                collector.recordDictionaryConflict()
                false
            }
        }

    private fun retain(batch: List<ResolvedSyscall>) {
        val accepted = (options.maxRetainedRecords - resolved.size).coerceAtLeast(0).coerceAtMost(batch.size)
        if (accepted > 0) {
            val retained = batch.subList(0, accepted)
            resolved.addAll(retained)
            retained.forEach { result ->
                collector.acknowledgeEmission(result)
                collector.acknowledgeRetainedRingCoverage(result)
            }
        }
        val discarded = batch.size - accepted
        if (discarded > 0) {
            retainedResultDrops += discarded
            collector.recordLoss(discarded.toLong())
        }
    }

    private fun refreshLossCounters() {
        val losses = source.readLossCount()
        check(losses >= reportedKernelLosses) { "kernel loss counter moved backwards" }
        if (losses != reportedKernelLosses) {
            collector.recordLoss(losses - reportedKernelLosses)
            reportedKernelLosses = losses
        }
        val markerFailures = source.readMarkerFailureCount()
        check(markerFailures >= reportedMarkerFailures) { "marker failure counter moved backwards" }
        if (markerFailures != reportedMarkerFailures) {
            if (!options.allTargetCapture) collector.recordLoss(markerFailures - reportedMarkerFailures)
            reportedMarkerFailures = markerFailures
        }
        val ambientInactive = source.readAmbientInactiveCount()
        check(ambientInactive >= reportedAmbientInactive) { "ambient inactive counter moved backwards" }
        if (ambientInactive != reportedAmbientInactive) {
            collector.recordAmbientInactive(ambientInactive - reportedAmbientInactive)
            reportedAmbientInactive = ambientInactive
        }
    }

    private fun requireCollecting() {
        check(state == TierESessionState.Collecting) { "Tier E profiler session is not collecting: $state" }
        check(lifecycle != TierESessionLifecycleState.DEAD) { "Tier E profiler session is dead" }
    }

    private companion object {
        private val NEXT_SESSION_EPOCH = AtomicLong()
        private const val TERMINAL_QUIESCENCE_TIMEOUT_NANOS = 1_000_000_000L
        private const val RECOVERED_EDGE_BYTES = 512L
        private const val RECOVERY_CANDIDATE_BYTES = 512L
        private const val RECOVERY_QUEUE_BYTES = 16L * 256L * 256L
        private const val FINAL_SCAN_BYTES = 4_096L * 256L
    }

    private fun taskIdentityFor(tid: Int): TaskIdentity {
        if (options.taskIdentityMode == TierETaskIdentityMode.REUSE_CONSECUTIVE) {
            lastTaskIdentity?.takeIf { it.tid == tid }?.let { return it }
        }
        return TaskIdentity.from(processIncarnation, tid, TaskLifetimeId(0)).also { identity ->
            if (options.taskIdentityMode == TierETaskIdentityMode.REUSE_CONSECUTIVE) lastTaskIdentity = identity
        }
    }
}

private fun SyscallInvocationEvent.toAttribution(
    task: TaskIdentity,
    ownedArgumentStorage: Boolean,
): SyscallAttribution {
    val invalidFlags = flags and SyscallInvocationEvent.FLAG_ARGUMENT_READ_FAILED
    val active = invocationId
        .takeIf { it != 0uL }
        ?.toLong()
        ?.takeIf { it > 0 }
        ?.let(::InvocationId)
    val status = when {
        invalidFlags != 0 -> AttributionStatus.KERNEL_CAPTURE_FAILED
        active == null -> AttributionStatus.NO_ACTIVE_INVOCATION
        else -> AttributionStatus.PENDING_DICTIONARY
    }
    if (!ownedArgumentStorage) {
        return SyscallAttribution(
            task = task,
            taskSequence = sequence.toLong().takeIf { it > 0 } ?: ktimeNs.toLong(),
            syscallNumber = syscallNr,
            args = args.map(ULong::toLong),
            invocationId = active.takeIf { status == AttributionStatus.PENDING_DICTIONARY },
            attributionStatus = status,
            captureFlags = flags,
            kernelTimestampNanos = ktimeNs,
            hostTgid = tgid,
            operand = operand,
        )
    }
    return SyscallAttribution.fromOwnedArguments(
        task = task,
        taskSequence = sequence.toLong().takeIf { it > 0 } ?: ktimeNs.toLong(),
        syscallNumber = syscallNr,
        ownedArgs = takeOwnedArguments(),
        invocationId = active.takeIf { status == AttributionStatus.PENDING_DICTIONARY },
        attributionStatus = status,
        captureFlags = flags,
        kernelTimestampNanos = ktimeNs,
        hostTgid = tgid,
        operand = operand,
    )
}

internal class TierEProfile(
    syscalls: List<ResolvedSyscall>,
    public val integrity: SessionIntegrity,
    recoveredCoverage: List<RecoveredCoverageEdge> = emptyList(),
) {
    public val syscalls: List<ResolvedSyscall> = java.util.List.copyOf(syscalls)
    public val recoveredCoverage: List<RecoveredCoverageEdge> = java.util.List.copyOf(recoveredCoverage)

    override fun equals(other: Any?): Boolean = other is TierEProfile && syscalls == other.syscalls && integrity == other.integrity

    override fun hashCode(): Int = 31 * syscalls.hashCode() + integrity.hashCode()

    override fun toString(): String = "TierEProfile(syscalls=$syscalls, integrity=$integrity)"
}

/** Benchmark-only userspace collector phase totals; zero outside explicitly instrumented runs. */
internal data class TierECollectorPhaseMetrics(
    val ringDrainNanos: Long = 0,
    val ringScanNanos: Long = 0,
    val ringPayloadSliceNanos: Long = 0,
    val ringDecodeNanos: Long = 0,
    val ringAppendNanos: Long = 0,
    val ringConsumerPublishNanos: Long = 0,
    val ringScannedRecords: Long = 0,
    val ringReadyRecords: Long = 0,
    val ringBatches: Long = 0,
    val ringMaxBatchRecords: Long = 0,
    val ringDrainP50UpperRecords: Long = 0,
    val ringDrainP95UpperRecords: Long = 0,
    val ringDrainP99UpperRecords: Long = 0,
    val kernelRingLosses: Long = 0,
    val retainedResultDrops: Long = 0,
    val pendingObservationBudgetDrops: Long = 0,
    val pendingObservationQueueDrops: Long = 0,
    val kernelExactAdmissions: Long = 0,
    val kernelMarkerDetached: Long = 0,
    val kernelTaskStorageUnavailable: Long = 0,
    val kernelStaleMarkerGeneration: Long = 0,
    val ringReaderInitializationNanos: Long = 0,
    val collectorJoinNanos: Long = 0,
    val polls: Long = 0,
    val allocationMeasurementAvailable: Boolean = false,
    val ringDrainAllocatedBytes: Long = 0,
    val collectorJoinAllocatedBytes: Long = 0,
    val observationConversionAllocatedBytes: Long = 0,
    val collectorResolutionAllocatedBytes: Long = 0,
    val resolvedEvidenceAllocatedBytes: Long = 0,
    val joinerEnqueueAllocatedBytes: Long = 0,
    val joinerTakeReadyAllocatedBytes: Long = 0,
    val uniqueEdgeGateAllocatedBytes: Long = 0,
    val uniqueEdgeSuppressionDiagnosticAllocatedBytes: Long = 0,
    val uniqueEdgeCandidateOwnershipAllocatedBytes: Long = 0,
    val uniqueEdgeCandidateDiagnosticAllocatedBytes: Long = 0,
    val batchFreezeAllocatedBytes: Long = 0,
)

/** Owned events plus benchmark-only ring-drain sub-phase totals. */
internal data class TierERingEventDrain(
    val events: List<SyscallInvocationEvent>,
    val metrics: TierERingDrainPhaseMetrics = TierERingDrainPhaseMetrics(),
)

internal data class TierECollectorPoll(
    val resolved: List<ResolvedSyscall>,
    val drainedEventCount: Int,
    val receiptAgesNanos: LongArray = LongArray(0),
)

@Suppress("TooGenericExceptionCaught") // Attempt independent retirement, preserving fatal identity and interruption.
private fun retireSessionResources(closeSource: () -> Unit, closeClock: () -> Unit) {
    var failure: Throwable? = null
    var interrupted = Thread.interrupted()
    for (release in listOf(closeSource, closeClock)) {
        try {
            release()
        } catch (cause: InterruptedException) {
            interrupted = true
            failure = CleanupFailures.merge(failure, cause)
        } catch (cause: Throwable) {
            failure = CleanupFailures.merge(failure, cause)
        }
        interrupted = Thread.interrupted() || interrupted
    }
    if (interrupted) Thread.currentThread().interrupt()
    failure?.let { throw it }
}

private fun TierERecoveryReader.stopForRetirement(onIncomplete: () -> Unit) {
    val termination = stopAndJoin()
    if (failed) onIncomplete()
    when (termination) {
        TierERecoveryReaderTermination.TERMINATED -> Unit
        TierERecoveryReaderTermination.STILL_RUNNING -> {
            onIncomplete()
            error("Tier E recovery reader has not retired")
        }
    }
}

internal data class TierERingDrainPhaseMetrics(
    val scanNanos: Long = 0,
    val payloadSliceNanos: Long = 0,
    val decodeNanos: Long = 0,
    val appendNanos: Long = 0,
    val consumerPublishNanos: Long = 0,
    val scannedRecords: Long = 0,
    val readyRecords: Long = 0,
    val readerInitializationNanos: Long = 0,
)
