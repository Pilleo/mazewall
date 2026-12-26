@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.io.InputStream

internal class HotSpotEvidenceAssembler(
    private val limits: HotSpotReplayLimits = HotSpotReplayLimits(),
    private val expectation: HotSpotCaptureExpectation? = null,
    private val expectedTarget: Pair<Int, ULong>? = null,
) {
    fun read(input: InputStream): StructuredProfileEvidence {
        val replay = begin()
        val receipt = HotSpotWireReader(limits, expectation?.schema ?: 1uL).read(input, replay::accept)
        return replay.finish(receipt)
    }

    fun begin(
        initialAdmittedPayloadBytes: Long = 0L,
        initialDiscardedPayloadBytes: Long = 0L,
    ): Accumulator = Accumulator(initialAdmittedPayloadBytes, initialDiscardedPayloadBytes)

    private sealed interface OccurrenceState {
        val identityOrNull: NegotiatedOccurrenceIdentity?

        data object Legacy : OccurrenceState {
            override val identityOrNull: NegotiatedOccurrenceIdentity? = null
        }

        data class AwaitingTerminal(
            val identity: NegotiatedOccurrenceIdentity,
        ) : OccurrenceState {
            override val identityOrNull: NegotiatedOccurrenceIdentity = identity
        }

        data class Paired(
            val identity: NegotiatedOccurrenceIdentity,
        ) : OccurrenceState {
            override val identityOrNull: NegotiatedOccurrenceIdentity = identity
        }

        data class Recovered(
            val identity: NegotiatedOccurrenceIdentity,
        ) : OccurrenceState {
            override val identityOrNull: NegotiatedOccurrenceIdentity = identity
        }
    }

    private sealed interface RetentionBuffer {
        data object Discarded : RetentionBuffer

        class Retained(
            var bytes: Int = 0,
            var event: HotSpotEvent? = null,
            var evidence: HotSpotStackEvidence? = null,
        ) : RetentionBuffer
    }

    private class Tracked(
        retain: Boolean,
        var state: OccurrenceState = OccurrenceState.Legacy,
    ) {
        var retention: RetentionBuffer = if (retain) RetentionBuffer.Retained() else RetentionBuffer.Discarded
        var seenEvent = false
        var seenTerminal = false
        val retained: Boolean get() = retention is RetentionBuffer.Retained
        val retainedBytes: Int get() = (retention as? RetentionBuffer.Retained)?.bytes ?: 0
    }

    internal inner class Accumulator(
        initialAdmittedPayloadBytes: Long = 0L,
        initialDiscardedPayloadBytes: Long = 0L,
    ) {
        private var session: String? = null
        private var target: Pair<Int, ULong>? = null
        private val tracked = linkedMapOf<String, Tracked>()
        private val eventOrder = mutableListOf<String>()
        private val recoveries = mutableListOf<String>()
        private var recoveryCount = 0
        private var recoveryInvalidations = 0uL
        private var recoveryErrors = 0uL
        private var discardedRecoveries = 0uL
        private var summary: HotSpotReplaySummary? = null
        private var retainedCount = 0
        private var bytes = 0
        internal var admittedPayloadBytes = initialAdmittedPayloadBytes
            private set
        internal var discardedPayloadBytes = initialDiscardedPayloadBytes
            private set
        private var payloadFailure: String? = null
        private var resolved = 0uL
        private var unavailable = 0uL
        private var skipped = 0uL
        private val mapper = HotSpotWireMapper(limits)
        val hasSession: Boolean get() = session != null

        fun attachSession(sessionId: String) {
            checkPayloadFailure()
            checkHotSpotProtocol(summary == null, "record after terminal summary")
            if (session == null) session = sessionId
            checkHotSpotProtocol(session == sessionId, "collector session changed")
        }

        fun accept(row: HotSpotWireRecord) {
            checkPayloadFailure()
            checkHotSpotProtocol(summary == null, "record after terminal summary")
            checkPayloadCapacity(row)
            if (session == null) session = row.sessionId
            checkHotSpotProtocol(session == row.sessionId, "collector session changed")
            when (row.kind) {
                HotSpotRecordKind.COLLECTOR_ATTACHED -> Unit
                HotSpotRecordKind.EVENT -> acceptEvent(row)
                HotSpotRecordKind.ENRICHMENT -> acceptTerminal(row)
                HotSpotRecordKind.RECOVERY -> acceptRecoveryRecord(row)
                HotSpotRecordKind.SESSION_SUMMARY -> acceptSummary(row)
                HotSpotRecordKind.SESSION_STARTED,
                HotSpotRecordKind.COLLECTOR_READY,
                HotSpotRecordKind.COLLECTOR_ERROR,
                -> throw HotSpotProtocolException("unsupported collector record kind ${row.kind.wireName}")
            }
        }

        private fun acceptRecoveryRecord(row: HotSpotWireRecord) {
            if (++recoveryCount > limits.maxTrackedOccurrences) throw HotSpotProtocolException("recovery record limit exceeded")
            if (expectation != null) {
                acceptRecovery(row)
            } else {
                val _ = row.objectValue.objectField("recovery")
            }
            val discard = row.byteSize > limits.maxRetainedBytes - bytes
            val nextBytes = if (discard) bytes else checkedRetainedAdd(bytes, row.byteSize)
            accountPayload(row.byteSize, if (discard) row.byteSize.toLong() else 0L)
            if (discard) {
                discardedRecoveries++
            } else {
                recoveries.add(row.rawJson)
                bytes = nextBytes
            }
        }

        private fun acceptSummary(row: HotSpotWireRecord) {
            if (expectation != null) {
                val expectedPid = (expectation as? HotSpotCaptureExpectation.Observed)?.target?.pid?.value
                    ?: expectedTarget?.first
                    ?: target?.first
                val expectedStartTicks = (expectation as? HotSpotCaptureExpectation.Observed)?.target?.processStartTicks?.toULong()
                    ?: expectedTarget?.second
                    ?: target?.second
                HotSpotNegotiatedSummary.validate(row, expectedPid, expectedStartTicks)
            }
            summary = mapper.summary(row)
        }

        private fun occurrence(row: HotSpotWireRecord): Tracked {
            val id = row.eventId ?: throw HotSpotProtocolException("occurrence record lacks event ID")
            return tracked[id] ?: run {
                if (tracked.size >= limits.maxTrackedOccurrences) throw HotSpotProtocolException("tracked occurrence limit exceeded")
                val retained = retainedCount < limits.maxRetainedOccurrences
                if (retained) retainedCount++
                Tracked(retained).also { tracked[id] = it }
            }
        }

        private fun payloadError(): Nothing {
            val message = "invalid or overflowing payload byte accounting"
            payloadFailure = message
            throw HotSpotProtocolException(message)
        }

        private fun checkPayloadFailure() {
            payloadFailure?.let { throw HotSpotProtocolException(it) }
        }

        private fun validateLedgerState(size: Int) {
            if (size < 0 || bytes !in 0..limits.maxRetainedBytes || admittedPayloadBytes < 0 || discardedPayloadBytes < 0) {
                payloadError()
            }
        }

        private fun verifyPayloadArithmetic(
            size: Int,
            prior: Int,
            discarded: Long,
            retainRow: Boolean,
        ) {
            try {
                Math.addExact(admittedPayloadBytes, size.toLong())
                Math.addExact(discardedPayloadBytes, discarded)
                if (retainRow) {
                    Math.addExact(bytes, size)
                    Math.addExact(prior, size)
                }
            } catch (_: ArithmeticException) {
                payloadError()
            }
        }

        private fun checkOccurrencePayload(
            record: Tracked?,
            size: Int,
        ) {
            val prior = record?.retainedBytes ?: 0
            if (prior !in 0..bytes) payloadError()
            val retained = record?.retained ?: (retainedCount < limits.maxRetainedOccurrences)
            if (!retained && prior != 0) payloadError()
            val evicted = retained && size > limits.maxRetainedBytes - bytes
            if (evicted && record != null && retainedCount <= 0) payloadError()
            val discarded = if (!retained || evicted) size.toLong() + prior.toLong() else 0L
            verifyPayloadArithmetic(size, prior, discarded, retained && !evicted)
        }

        private fun checkPayloadCapacity(row: HotSpotWireRecord) {
            when (row.kind) {
                HotSpotRecordKind.EVENT,
                HotSpotRecordKind.ENRICHMENT,
                -> {
                    validateLedgerState(row.byteSize)
                    checkOccurrencePayload(tracked[row.eventId], row.byteSize)
                }
                HotSpotRecordKind.RECOVERY -> {
                    validateLedgerState(row.byteSize)
                    val discarded = if (row.byteSize > limits.maxRetainedBytes - bytes) row.byteSize.toLong() else 0L
                    verifyPayloadArithmetic(row.byteSize, 0, discarded, discarded == 0L)
                }
                HotSpotRecordKind.COLLECTOR_ATTACHED,
                HotSpotRecordKind.SESSION_STARTED,
                HotSpotRecordKind.COLLECTOR_READY,
                HotSpotRecordKind.COLLECTOR_ERROR,
                HotSpotRecordKind.SESSION_SUMMARY,
                -> Unit
            }
        }

        private fun checkedRetainedAdd(
            current: Int,
            size: Int,
        ): Int {
            if (current < 0 || size < 0) payloadError()
            return try {
                Math.addExact(current, size)
            } catch (_: ArithmeticException) {
                payloadError()
            }
        }

        // Event, enrichment and recovery line byte sizes are supplied by the wire reader.
        private fun accountPayload(
            size: Int,
            discarded: Long,
        ) {
            if (size < 0 || discarded < 0 || admittedPayloadBytes < 0 || discardedPayloadBytes < 0) payloadError()
            val admitted: Long
            val dropped: Long
            try {
                admitted = Math.addExact(admittedPayloadBytes, size.toLong())
                dropped = Math.addExact(discardedPayloadBytes, discarded)
            } catch (_: ArithmeticException) {
                payloadError()
            }
            admittedPayloadBytes = admitted
            discardedPayloadBytes = dropped
        }

        private fun charge(
            record: Tracked,
            size: Int,
        ) {
            val buffer = when (val current = record.retention) {
                RetentionBuffer.Discarded -> {
                    if (size < 0 || bytes < 0) payloadError()
                    accountPayload(size, size.toLong())
                    return
                }
                is RetentionBuffer.Retained -> current
            }
            if (size < 0 || bytes < 0 || buffer.bytes < 0 || buffer.bytes > bytes) payloadError()
            if (size > limits.maxRetainedBytes - bytes) {
                if (retainedCount <= 0) payloadError()
                accountPayload(size, size.toLong() + buffer.bytes.toLong())
                bytes -= buffer.bytes
                record.retention = RetentionBuffer.Discarded
                retainedCount--
            } else {
                val nextBytes = checkedRetainedAdd(bytes, size)
                val nextRecordBytes = checkedRetainedAdd(buffer.bytes, size)
                accountPayload(size, 0L)
                bytes = nextBytes
                buffer.bytes = nextRecordBytes
            }
        }

        private fun acceptEvent(row: HotSpotWireRecord) {
            val record = occurrence(row)
            checkHotSpotProtocol(!record.seenEvent, "duplicate occurrence event")
            val event = mapper.event(row)
            if (expectation != null) {
                val negotiated = HotSpotNegotiatedWire.validateEventOccurrence(
                    row,
                    row.objectValue.objectField("event"),
                    event,
                    expectation,
                )
                if (expectation is HotSpotCaptureExpectation.Observed) {
                    HotSpotObservedWire.event(row, expectation.target)
                }
                record.state = OccurrenceState.AwaitingTerminal(negotiated)
            }
            val identity = event.pid.value to event.processStartTicks
            checkHotSpotProtocol(target == null || target == identity, "target/process generation changed")
            target = identity
            record.seenEvent = true
            eventOrder.add(row.eventId ?: throw HotSpotProtocolException("event lacks occurrence identity"))
            charge(record, row.byteSize)
            (record.retention as? RetentionBuffer.Retained)?.event = event
        }

        private fun terminalRecord(row: HotSpotWireRecord): Tracked {
            val id = row.eventId ?: throw HotSpotProtocolException("occurrence record lacks event ID")
            return if (expectation != null) {
                tracked[id] ?: throw HotSpotProtocolException("terminal preceded original event")
            } else {
                occurrence(row)
            }
        }

        private fun acceptTerminal(row: HotSpotWireRecord) {
            val record = terminalRecord(row)
            checkHotSpotProtocol(!record.seenTerminal, "duplicate occurrence terminal")
            val evidence = mapper.evidence(row)
            if (expectation != null) {
                val awaiting = record.state as? OccurrenceState.AwaitingTerminal
                    ?: throw HotSpotProtocolException("terminal preceded original event")
                HotSpotNegotiatedWire.validateTerminalOccurrence(
                    row.objectValue.objectField("evidence"),
                    evidence,
                    awaiting.identity,
                    expectation,
                )
                record.state = OccurrenceState.Paired(awaiting.identity)
            }
            when (evidence.attribution) {
                HotSpotAttribution.EVENT_CORRELATED -> resolved++
                HotSpotAttribution.UNAVAILABLE -> unavailable++
                HotSpotAttribution.SKIPPED -> skipped++
            }
            record.seenTerminal = true
            charge(record, row.byteSize)
            (record.retention as? RetentionBuffer.Retained)?.evidence = evidence
        }

        fun finish(receipt: HotSpotWireReceipt? = null): StructuredProfileEvidence {
            checkPayloadFailure()
            val final = summary ?: throw HotSpotProtocolException("EOF without final summary")
            checkHotSpotProtocol(tracked.values.all { it.seenEvent && it.seenTerminal }, "unpaired event/terminal at final summary")
            if (final.received != eventOrder.size.toULong() ||
                final.resolved != resolved ||
                final.unavailable != unavailable ||
                final.skipped != skipped
            ) {
                    throw HotSpotProtocolException("summary terminal counters do not match delivered records")
                }
            if (expectation != null) validateNegotiatedFinal(final)
            return build(final, true, receipt)
        }

        private fun acceptRecovery(row: HotSpotWireRecord) {
            val record = tracked[row.eventId] ?: throw HotSpotProtocolException("orphan recovery")
            val value = row.objectValue.objectField("recovery")
            val paired = record.state as? OccurrenceState.Paired
            checkHotSpotProtocol(
                record.seenTerminal &&
                    paired != null &&
                    paired.identity.correlationId > 0uL &&
                    value.ulong("correlation_id") == paired.identity.correlationId &&
                    value.ulong("recovery_boot_ns") > 0uL,
                "invalid recovery reference",
            )
            record.state = OccurrenceState.Recovered(checkNotNull(paired).identity)
            if (value.boolean("invalidated")) recoveryInvalidations++
            if (!value.optionalText("error").isNullOrEmpty()) recoveryErrors++
        }

        private fun validateNegotiatedFinal(final: HotSpotReplaySummary) {
            val value = Json.parseToJsonElement(final.rawJson) as JsonObject
            val stats = value.objectField("enrichment")
            checkHotSpotProtocol(
                stats.ulong("recovery_attempts") == recoveryCount.toULong() &&
                    stats.ulong("recovery_invalidations") == recoveryInvalidations &&
                    stats.ulong("recovery_errors") == recoveryErrors,
                "summary recovery counts mismatch",
            )
            val possible = value.objectField("selected_event_accounting").uint("possible_cpus")
            checkHotSpotProtocol(
                tracked.values.all { (it.state.identityOrNull?.cpu ?: 0u) < possible },
                "event CPU outside possible cardinality",
            )
        }

        fun snapshot(): StructuredProfileEvidence {
            checkPayloadFailure()
            val observed = summary ?: HotSpotReplaySummary(
                eventOrder.size.toULong(),
                resolved,
                unavailable,
                skipped,
                false,
                false,
                null,
                "{\"kind\":\"partial_snapshot\",\"summary\":{\"terminal_accounting_complete\":false}}",
            )
            return build(observed.copy(terminalAccountingComplete = false), false)
        }

        private fun build(
            final: HotSpotReplaySummary,
            finalized: Boolean,
            wireReceipt: HotSpotWireReceipt? = null,
        ): StructuredProfileEvidence {
            val records = eventOrder.mapNotNull { id ->
                val record = tracked.getValue(id)
                val buffer = record.retention as? RetentionBuffer.Retained
                if (buffer != null && record.seenEvent && record.seenTerminal) {
                    HotSpotOccurrence(id, checkNotNull(buffer.event), checkNotNull(buffer.evidence))
                } else {
                    null
                }
            }
            val discardedOccurrences = tracked.values.count { !it.retained }.toULong()
            var reconstructedBytes = 0
            for (record in tracked.values) {
                val buffer = record.retention as? RetentionBuffer.Retained
                if (buffer != null && record.seenEvent && record.seenTerminal) {
                    reconstructedBytes = Math.addExact(reconstructedBytes, buffer.bytes)
                }
            }
            for (recoveryJson in recoveries) {
                val recBytes = recoveryJson.toByteArray(Charsets.UTF_8).size
                reconstructedBytes = Math.addExact(reconstructedBytes, recBytes)
            }
            if (finalized) {
                checkHotSpotProtocol(
                    reconstructedBytes == bytes,
                    "running bytes ledger ($bytes) does not match reconstructed retained charge ($reconstructedBytes)",
                )
                checkHotSpotProtocol(
                    reconstructedBytes <= limits.maxRetainedBytes,
                    "retained bytes ($reconstructedBytes) exceed budget (${limits.maxRetainedBytes})",
                )
            }
            val allPaired = tracked.values.all { it.seenEvent && it.seenTerminal }
            val counts = HotSpotAccumulatorCounts(
                admittedOccurrences = tracked.size.toULong(),
                retainedOccurrences = records.size.toULong(),
                discardedOccurrences = discardedOccurrences,
                admittedRecoveries = recoveryCount.toULong(),
                retainedRecoveries = recoveries.size.toULong(),
                discardedRecoveries = discardedRecoveries,
                retainedBytes = bytes,
                resolved = resolved,
                unavailable = unavailable,
                skipped = skipped,
                allPaired = allPaired,
                chargedBytes = reconstructedBytes,
                admittedPayloadBytes = admittedPayloadBytes,
                discardedPayloadBytes = discardedPayloadBytes,
            )
            val summaryJson = try {
                Json.parseToJsonElement(final.rawJson) as? JsonObject
            } catch (_: SerializationException) {
                null
            }
            val accountingOutcome = if (finalized) {
                HotSpotCollectionAccounting.evaluate(
                    summaryObject = summaryJson,
                    wireReceipt = wireReceipt,
                    counts = counts,
                    expectedSessionId = session.orEmpty(),
                    expectedPid = target?.first,
                    expectedStartTicks = target?.second,
                    physicalDrainComplete = final.physicalDrainComplete,
                    terminalAccountingComplete = final.terminalAccountingComplete,
                )
            } else {
                HotSpotCollectionOutcome.Unknown("snapshot unfinalized")
            }
            return StructuredProfileEvidence(
                sessionId = checkNotNull(session),
                records = records,
                summary = final,
                recoveries = recoveries,
                retention = HotSpotRetentionFacts(
                    discardedOccurrences = discardedOccurrences,
                    retainedBytes = bytes,
                    discardedRecoveries = discardedRecoveries,
                    finalized = finalized,
                    pendingOccurrences = tracked.values.count { !it.seenEvent || !it.seenTerminal }.toULong(),
                ),
                runtimeProfile = expectation?.runtimeProfile,
                collectionAccounting = accountingOutcome,
                collectionReceipt = HotSpotCollectionReceipt(wireReceipt, counts),
            )
        }
    }
}
