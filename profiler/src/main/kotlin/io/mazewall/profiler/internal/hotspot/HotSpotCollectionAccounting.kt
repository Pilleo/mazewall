@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

internal sealed interface HotSpotCollectionOutcome {
    val complete: Boolean
    val lossFree: Boolean

    data class Unknown(
        val reason: String,
        val unprovenSources: List<String> = emptyList(),
    ) : HotSpotCollectionOutcome {
        override val complete: Boolean get() = false
        override val lossFree: Boolean get() = false
    }

    data class ReconciledWithLoss(
        val totalLost: ULong,
        val sourceLosses: Map<String, ULong>,
        val identities: Map<String, String>,
    ) : HotSpotCollectionOutcome {
        override val complete: Boolean get() = true
        override val lossFree: Boolean get() = false
    }

    data class ReconciledWithoutLoss(
        val identities: Map<String, String>,
    ) : HotSpotCollectionOutcome {
        override val complete: Boolean get() = true
        override val lossFree: Boolean get() = true
    }
}

internal data class HotSpotSourceAdmission(
    val mapId: UInt,
    val possibleCpus: Int,
    val generation: ULong,
    val final: Boolean = false,
    val quiesced: Boolean = false,
    val joined: Boolean = false,
    val retired: Boolean = false,
    val error: String? = null,
    val overflow: Boolean = false,
    val coverage: Boolean = false,
)

internal data class HotSpotSourceAdmissionContext(
    val selectedEvents: HotSpotSourceAdmission? = null,
    val definitions: HotSpotSourceAdmission? = null,
    val isModelOnly: Boolean = false,
)

internal data class HotSpotAccumulatorCounts(
    val admittedOccurrences: ULong,
    val retainedOccurrences: ULong,
    val discardedOccurrences: ULong,
    val admittedRecoveries: ULong,
    val retainedRecoveries: ULong,
    val discardedRecoveries: ULong,
    val retainedBytes: Int,
    val resolved: ULong,
    val unavailable: ULong,
    val skipped: ULong,
    val allPaired: Boolean,
    val chargedBytes: Int? = null,
    val admittedPayloadBytes: Long,
    val discardedPayloadBytes: Long,
)

private const val MAX_LINUX_PID = 4194304
private const val MAX_LINUX_PID_ULONG = 4194304uL
private const val MAX_RETAINED_BYTES = 33554432
private const val SHA256_HEX_LENGTH = 64

private sealed interface AccountingStep<out T> {
    data class Ok<T>(
        val value: T,
    ) : AccountingStep<T>

    data class Fail(
        val unknown: HotSpotCollectionOutcome.Unknown,
    ) : AccountingStep<Nothing>
}

private inline fun <T, R> AccountingStep<T>.then(block: (T) -> AccountingStep<R>): AccountingStep<R> =
    when (this) {
        is AccountingStep.Ok -> block(value)
        is AccountingStep.Fail -> this
    }

private data class ValidatedTarget(
    val sessionId: String,
    val pid: Int,
    val startTicks: ULong,
)

private data class AdmittedWork(
    val target: ValidatedTarget,
    val selectedAdmission: HotSpotSourceAdmission,
    val defAdmission: HotSpotSourceAdmission,
    val isModelOnly: Boolean,
)

private data class RetainedWork(
    val admitted: AdmittedWork,
    val retentionLoss: ULong,
)

private data class EnvelopeWork(
    val retained: RetainedWork,
    val envelope: JsonObject,
)

private data class SourcesWork(
    val envelopeWork: EnvelopeWork,
    val sources: JsonObject,
)

private data class SelectedWork(
    val sourcesWork: SourcesWork,
    val selectedLost: ULong,
    val selectedMapId: UInt,
)

private data class EnrichedWork(
    val selectedWork: SelectedWork,
    val enrichmentLost: ULong,
)

private data class ReconciledWork(
    val enrichedWork: EnrichedWork,
    val defLost: ULong,
    val defMapId: UInt,
)

private fun parseStrictULong(element: JsonElement?): ULong? {
    val p = element as? JsonPrimitive ?: return null
    if (p.isString || p.content.isEmpty() || p.content.any { it !in '0'..'9' }) return null
    return p.content.toULongOrNull()
}

private fun parseCanonicalOrAlias(
    obj: JsonObject,
    canonicalKey: String,
    aliasKey: String,
): ULong? {
    val hasCanonical = canonicalKey in obj
    val hasAlias = aliasKey in obj
    val canonicalVal = if (hasCanonical) parseStrictULong(obj[canonicalKey]) else null
    val aliasVal = if (hasAlias) parseStrictULong(obj[aliasKey]) else null
    val malformed = (hasCanonical && canonicalVal == null) || (hasAlias && aliasVal == null)
    val conflicting = canonicalVal != null && aliasVal != null && canonicalVal != aliasVal
    return if ((!hasCanonical && !hasAlias) || malformed || conflicting) null else (canonicalVal ?: aliasVal)
}

private fun checkedAdd(
    a: ULong,
    b: ULong,
): ULong? {
    val sum = a + b
    return if (sum < a) null else sum
}

private fun requireReceiptBoolean(
    sourceName: String,
    sourceJson: JsonObject,
    key: String,
    expectedValue: Boolean,
    admissionValue: Boolean,
    mismatchLabel: String = key,
): HotSpotCollectionOutcome.Unknown? {
    val actual = (sourceJson[key] as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull
    return when {
        actual == null ->
            HotSpotCollectionOutcome.Unknown("$sourceName receipt $key missing or not boolean", listOf(sourceName))
        actual != expectedValue || actual != admissionValue ->
            HotSpotCollectionOutcome.Unknown(
                "$sourceName receipt $mismatchLabel contradiction: expected $admissionValue, got $actual",
                listOf(sourceName),
            )
        else -> null
    }
}

private fun validateReceiptErrorFact(
    sourceName: String,
    sourceJson: JsonObject,
    admission: HotSpotSourceAdmission,
): HotSpotCollectionOutcome.Unknown? {
    val errElem = if (sourceJson.containsKey("error")) sourceJson["error"] else null
    val malformed = sourceJson.containsKey("error") && errElem !is JsonNull && !(errElem is JsonPrimitive && errElem.isString)
    val receiptErrStr = if (errElem is JsonPrimitive && errElem.isString) errElem.content.takeIf { it.isNotEmpty() } else null
    return when {
        !sourceJson.containsKey("error") ->
            HotSpotCollectionOutcome.Unknown("$sourceName receipt error missing", listOf(sourceName))
        malformed ->
            HotSpotCollectionOutcome.Unknown("$sourceName receipt error malformed or wrong type", listOf(sourceName))
        receiptErrStr != null ->
            HotSpotCollectionOutcome.Unknown("$sourceName receipt error: $receiptErrStr", listOf(sourceName))
        receiptErrStr != admission.error ->
            HotSpotCollectionOutcome.Unknown("$sourceName receipt error contradiction", listOf(sourceName))
        else -> null
    }
}

private fun validateReceiptFacts(
    sourceName: String,
    sourceJson: JsonObject,
    admission: HotSpotSourceAdmission,
): HotSpotCollectionOutcome.Unknown? =
    listOfNotNull(
        requireReceiptBoolean(sourceName, sourceJson, "final", true, admission.final, "finality"),
        requireReceiptBoolean(sourceName, sourceJson, "quiesced", true, admission.quiesced),
        requireReceiptBoolean(sourceName, sourceJson, "joined", true, admission.joined),
        requireReceiptBoolean(sourceName, sourceJson, "retired", true, admission.retired),
        requireReceiptBoolean(sourceName, sourceJson, "coverage", true, admission.coverage),
        requireReceiptBoolean(sourceName, sourceJson, "overflow", false, admission.overflow),
        validateReceiptErrorFact(sourceName, sourceJson, admission),
    ).firstOrNull()

internal object HotSpotCollectionAccounting {
    fun evaluate(
        summaryObject: JsonObject?,
        wireReceipt: HotSpotWireReceipt?,
        counts: HotSpotAccumulatorCounts,
        expectedSessionId: String,
        expectedPid: Int? = null,
        expectedStartTicks: ULong? = null,
        physicalDrainComplete: Boolean,
        terminalAccountingComplete: Boolean,
        admissionContext: HotSpotSourceAdmissionContext? = null,
    ): HotSpotCollectionOutcome {
        val result = validateTarget(expectedSessionId, expectedPid, expectedStartTicks)
            .then { work -> validateAdmissions(work, admissionContext) }
            .then { work -> validateLocalRetention(work, physicalDrainComplete, terminalAccountingComplete, counts) }
            .then { work -> validateEnvelopeIdentity(work, summaryObject) }
            .then { work -> validateWireAndPayload(work, wireReceipt, counts) }
            .then { work -> validateSourcesObject(work) }
            .then { work -> validateSelectedEvents(work, counts) }
            .then { work -> validateEnrichment(work, counts) }
            .then { work -> validateDefinitions(work) }
        return when (result) {
            is AccountingStep.Ok -> result.value
            is AccountingStep.Fail -> result.unknown
        }
    }

    private fun validateTarget(
        expectedSessionId: String,
        expectedPid: Int?,
        expectedStartTicks: ULong?,
    ): AccountingStep<ValidatedTarget> {
        val pid = expectedPid?.takeIf { it in 1..MAX_LINUX_PID }
        return when {
            expectedSessionId.isBlank() ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("expectedSessionId cannot be blank", listOf("target")))
            pid == null ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("expectedPid missing or out of valid range (1..$MAX_LINUX_PID)", listOf("target")),
                )
            expectedStartTicks == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("expectedStartTicks missing", listOf("target")))
            else -> AccountingStep.Ok(ValidatedTarget(expectedSessionId, pid, expectedStartTicks))
        }
    }

    private fun validateSingleAdmission(
        sourceName: String,
        admission: HotSpotSourceAdmission,
    ): HotSpotCollectionOutcome.Unknown? =
        when {
            admission.mapId == 0u || admission.possibleCpus <= 0 ->
                HotSpotCollectionOutcome.Unknown("$sourceName admission mapId or possibleCpus non-positive", listOf(sourceName))
            !admission.final || !admission.quiesced || !admission.joined || !admission.retired ->
                HotSpotCollectionOutcome.Unknown("$sourceName admission not final/quiesced/joined/retired", listOf(sourceName))
            !admission.error.isNullOrEmpty() ->
                HotSpotCollectionOutcome.Unknown("$sourceName admission error: ${admission.error}", listOf(sourceName))
            admission.overflow ->
                HotSpotCollectionOutcome.Unknown("$sourceName admission indicates overflow", listOf(sourceName))
            !admission.coverage ->
                HotSpotCollectionOutcome.Unknown("$sourceName admission coverage not established", listOf(sourceName))
            else -> null
        }

    private fun validateAdmissions(
        target: ValidatedTarget,
        admissionContext: HotSpotSourceAdmissionContext?,
    ): AccountingStep<AdmittedWork> =
        when {
            admissionContext == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("source admission context absent", listOf("sources")))
            admissionContext.selectedEvents == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events admission absent", listOf("selected_events")))
            admissionContext.definitions == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("definitions admission absent", listOf("definitions")))
            else -> {
                val selected = admissionContext.selectedEvents
                val definitions = admissionContext.definitions
                val failure = validateSingleAdmission("selected_events", selected) ?: validateSingleAdmission("definitions", definitions)
                if (failure != null) AccountingStep.Fail(failure) else AccountingStep.Ok(AdmittedWork(target, selected, definitions, admissionContext.isModelOnly))
            }
        }

    private fun validateRetainedBytes(counts: HotSpotAccumulatorCounts): HotSpotCollectionOutcome.Unknown? {
        val independentCharge = counts.chargedBytes
        return when {
            independentCharge == null ->
                HotSpotCollectionOutcome.Unknown("independent retained byte charge absent", listOf("retention"))
            counts.retainedBytes != independentCharge ->
                HotSpotCollectionOutcome.Unknown(
                    "retainedBytes (${counts.retainedBytes}) does not match independent charge ($independentCharge)",
                    listOf("retention"),
                )
            independentCharge !in 0..MAX_RETAINED_BYTES ->
                HotSpotCollectionOutcome.Unknown("retained byte charge out of valid range: $independentCharge", listOf("retention"))
            counts.retainedOccurrences == 0uL && counts.retainedRecoveries == 0uL && independentCharge != 0 ->
                HotSpotCollectionOutcome.Unknown("retainedBytes must be zero when zero records are retained", listOf("retention"))
            else -> null
        }
    }

    private fun validateLocalRetention(
        admitted: AdmittedWork,
        physicalDrainComplete: Boolean,
        terminalAccountingComplete: Boolean,
        counts: HotSpotAccumulatorCounts,
    ): AccountingStep<RetainedWork> {
        val expectedOcc = checkedAdd(counts.retainedOccurrences, counts.discardedOccurrences)
        val expectedRec = checkedAdd(counts.retainedRecoveries, counts.discardedRecoveries)
        val retentionLoss = checkedAdd(counts.discardedOccurrences, counts.discardedRecoveries)
        return when {
            !physicalDrainComplete -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("physical drain incomplete"))
            !terminalAccountingComplete -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("terminal accounting incomplete"))
            !counts.allPaired -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("unpaired event/terminal records remain"))
            expectedOcc == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("retention occurrences count overflow", listOf("retention")))
            counts.admittedOccurrences != expectedOcc ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("retention occurrence accounting mismatch", listOf("retention")))
            expectedRec == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("retention recoveries count overflow", listOf("retention")))
            counts.admittedRecoveries != expectedRec ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("retention recovery accounting mismatch", listOf("retention")))
            retentionLoss == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("retention loss count overflow", listOf("retention")))
            else -> {
                val byteFailure = validateRetainedBytes(counts)
                if (byteFailure != null) AccountingStep.Fail(byteFailure) else AccountingStep.Ok(RetainedWork(admitted, retentionLoss))
            }
        }
    }

    private fun validateEnvelopeIdentity(
        retained: RetainedWork,
        summaryObject: JsonObject?,
    ): AccountingStep<EnvelopeWork> {
        if (summaryObject == null) {
            return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("summary object absent"))
        }
        val envelope = summaryObject["production_accounting"] as? JsonObject
            ?: return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("production_accounting extension absent"))
        val schema = parseStrictULong(envelope["schema"])
        val session = (envelope["session_id"] as? JsonPrimitive)?.content
        val target = retained.admitted.target
        val failure = when {
            schema == null -> HotSpotCollectionOutcome.Unknown("production_accounting schema missing or invalid")
            schema != 1uL -> HotSpotCollectionOutcome.Unknown("unsupported production_accounting schema $schema")
            session == null -> HotSpotCollectionOutcome.Unknown("production_accounting session_id missing")
            session != target.sessionId ->
                HotSpotCollectionOutcome.Unknown("session ID mismatch: expected ${target.sessionId}, got $session", listOf("target"))
            else -> validateEnvelopeProcess(target, envelope)
        }
        return if (failure != null) AccountingStep.Fail(failure) else AccountingStep.Ok(EnvelopeWork(retained, envelope))
    }

    private fun validateEnvelopeProcess(
        target: ValidatedTarget,
        envelope: JsonObject,
    ): HotSpotCollectionOutcome.Unknown? {
        val envelopePid = parseStrictULong(envelope["host_pid"])?.takeIf { it in 1uL..MAX_LINUX_PID_ULONG }?.toInt()
        val envelopeBirth = parseStrictULong(envelope["process_start_ticks"])
        return when {
            envelopePid == null ->
                HotSpotCollectionOutcome.Unknown("host_pid missing, negative or out of valid PID range in production_accounting", listOf("target"))
            envelopePid != target.pid ->
                HotSpotCollectionOutcome.Unknown("host PID mismatch: expected ${target.pid}, got $envelopePid", listOf("target"))
            envelopeBirth == null ->
                HotSpotCollectionOutcome.Unknown("process_start_ticks missing or negative in production_accounting", listOf("target"))
            envelopeBirth != target.startTicks ->
                HotSpotCollectionOutcome.Unknown("process start ticks mismatch: expected ${target.startTicks}, got $envelopeBirth", listOf("target"))
            else -> null
        }
    }

    private fun validateWireAndPayload(
        envelopeWork: EnvelopeWork,
        wireReceipt: HotSpotWireReceipt?,
        counts: HotSpotAccumulatorCounts,
    ): AccountingStep<EnvelopeWork> {
        if (wireReceipt == null || !wireReceipt.validEof) {
            return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("wire receipt absent or EOF invalid", listOf("wire")))
        }
        val wirePrefix = envelopeWork.envelope["wire_prefix"] as? JsonObject
            ?: return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("wire_prefix missing in production_accounting", listOf("wire")))
        val prefixRecords = parseStrictULong(wirePrefix["records"])
        val prefixBytes = parseStrictULong(wirePrefix["bytes"])
        val prefixSha = (wirePrefix["sha256"] as? JsonPrimitive)?.content
        val wireMatches = prefixRecords == wireReceipt.records && prefixBytes == wireReceipt.bytes && prefixSha == wireReceipt.sha256
        val failure = when {
            prefixRecords == null -> HotSpotCollectionOutcome.Unknown("wire_prefix records missing or negative", listOf("wire"))
            prefixBytes == null -> HotSpotCollectionOutcome.Unknown("wire_prefix bytes missing or negative", listOf("wire"))
            prefixSha == null -> HotSpotCollectionOutcome.Unknown("wire_prefix sha256 missing", listOf("wire"))
            prefixSha.length != SHA256_HEX_LENGTH -> HotSpotCollectionOutcome.Unknown("wire_prefix sha256 malformed", listOf("wire"))
            !wireMatches ->
                HotSpotCollectionOutcome.Unknown(
                    "wire prefix mismatch: expected ${wireReceipt.records} recs/${wireReceipt.bytes} bytes/${wireReceipt.sha256}, " +
                        "got $prefixRecords recs/$prefixBytes bytes/$prefixSha",
                    listOf("wire"),
                )
            else -> validatePayloadBytes(counts)
        }
        return if (failure != null) AccountingStep.Fail(failure) else AccountingStep.Ok(envelopeWork)
    }

    private fun validatePayloadBytes(counts: HotSpotAccumulatorCounts): HotSpotCollectionOutcome.Unknown? {
        if (counts.admittedPayloadBytes < 0 || counts.discardedPayloadBytes < 0) {
            return HotSpotCollectionOutcome.Unknown("negative payload byte count", listOf("retention"))
        }
        val accountedPayloadBytes = try {
            Math.addExact(counts.retainedBytes.toLong(), counts.discardedPayloadBytes)
        } catch (_: ArithmeticException) {
            return HotSpotCollectionOutcome.Unknown("payload byte count overflow", listOf("retention"))
        }
        return if (counts.admittedPayloadBytes != accountedPayloadBytes) {
            HotSpotCollectionOutcome.Unknown("payload byte accounting mismatch", listOf("retention"))
        } else {
            null
        }
    }

    private fun validateSourcesObject(envelopeWork: EnvelopeWork): AccountingStep<SourcesWork> {
        val sources = envelopeWork.envelope["sources"] as? JsonObject
        return if (sources == null) {
            AccountingStep.Fail(
                HotSpotCollectionOutcome.Unknown("sources missing in production_accounting", listOf("selected_events", "definitions", "enrichment")),
            )
        } else {
            AccountingStep.Ok(SourcesWork(envelopeWork, sources))
        }
    }

    private fun validateSourceIdentity(
        sourceName: String,
        sourceJson: JsonObject,
        admission: HotSpotSourceAdmission,
    ): AccountingStep<UInt> {
        val rawMapId = parseCanonicalOrAlias(sourceJson, "map_id", "mapId")
        val rawCpus = parseCanonicalOrAlias(sourceJson, "possible_cpus", "possibleCpus")
        val gen = parseCanonicalOrAlias(sourceJson, "generation", "generation")
        return when {
            rawMapId == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("$sourceName map_id missing or malformed", listOf(sourceName)))
            rawMapId !in 1uL..UInt.MAX_VALUE.toULong() ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("$sourceName map_id out of uint32 range: $rawMapId", listOf(sourceName)))
            rawMapId.toUInt() != admission.mapId ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("$sourceName map_id mismatch: expected ${admission.mapId}, got ${rawMapId.toUInt()}", listOf(sourceName)),
                )
            rawCpus == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("$sourceName possible_cpus missing or malformed", listOf(sourceName)))
            rawCpus !in 1uL..Int.MAX_VALUE.toULong() ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("$sourceName possible_cpus out of int32 range: $rawCpus", listOf(sourceName)))
            rawCpus.toInt() != admission.possibleCpus ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("$sourceName possible_cpus mismatch: expected ${admission.possibleCpus}, got ${rawCpus.toInt()}", listOf(sourceName)),
                )
            gen == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("$sourceName generation missing or malformed", listOf(sourceName)))
            gen != admission.generation ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("$sourceName generation mismatch: expected ${admission.generation}, got $gen", listOf(sourceName)),
                )
            else -> {
                val factFailure = validateReceiptFacts(sourceName, sourceJson, admission)
                if (factFailure != null) AccountingStep.Fail(factFailure) else AccountingStep.Ok(rawMapId.toUInt())
            }
        }
    }

    private fun validateSelectedEvents(
        sourcesWork: SourcesWork,
        counts: HotSpotAccumulatorCounts,
    ): AccountingStep<SelectedWork> {
        val selected = sourcesWork.sources["selected_events"] as? JsonObject
            ?: return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events receipt missing", listOf("selected_events")))
        val complete = (selected["complete"] as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull ?: false
        if (!complete) {
            return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events accounting incomplete", listOf("selected_events")))
        }
        val selectedAdmission = sourcesWork.envelopeWork.retained.admitted.selectedAdmission
        return validateSelectedCounts(selected, counts.admittedOccurrences)
            .then { lost ->
                validateSourceIdentity("selected_events", selected, selectedAdmission)
                    .then { mapId -> AccountingStep.Ok(SelectedWork(sourcesWork, lost, mapId)) }
            }
    }

    private fun validateSelectedCounts(
        selected: JsonObject,
        admittedOccurrences: ULong,
    ): AccountingStep<ULong> {
        val attempted = parseCanonicalOrAlias(selected, "attempted", "attempted")
        val submitted = parseCanonicalOrAlias(selected, "submitted", "submitted")
        val received = parseCanonicalOrAlias(selected, "received", "received")
        val lost = parseCanonicalOrAlias(selected, "reserve_failed", "reserveFailed")
        val sum = if (submitted != null && lost != null) checkedAdd(submitted, lost) else null
        return when {
            attempted == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events attempted missing or malformed", listOf("selected_events")))
            submitted == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events submitted missing or malformed", listOf("selected_events")))
            received == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events received missing or malformed", listOf("selected_events")))
            lost == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events reserve_failed missing, malformed or negative", listOf("selected_events")))
            sum == null ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events conservation sum overflow", listOf("selected_events")))
            attempted != sum ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown(
                        "selected_events conservation violated: attempted=$attempted != submitted=$submitted + reserve_failed=$lost",
                        listOf("selected_events"),
                    ),
                )
            submitted != received ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected_events submitted=$submitted != received=$received", listOf("selected_events")))
            received != admittedOccurrences ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("selected received does not match admitted occurrences", listOf("selected_events")))
            else -> AccountingStep.Ok(lost)
        }
    }

    private fun validateEnrichment(
        selectedWork: SelectedWork,
        counts: HotSpotAccumulatorCounts,
    ): AccountingStep<EnrichedWork> {
        val enrichment = selectedWork.sourcesWork.sources["enrichment"] as? JsonObject
            ?: return AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment receipt missing", listOf("enrichment")))
        val received = parseCanonicalOrAlias(enrichment, "received", "attempted")
        val resolved = parseCanonicalOrAlias(enrichment, "resolved", "submitted")
        val unavailable = parseCanonicalOrAlias(enrichment, "unavailable", "reserve_failed")
        val skipped = parseCanonicalOrAlias(enrichment, "skipped", "skipped")
        return when {
            received == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment received missing or malformed", listOf("enrichment")))
            received != counts.admittedOccurrences ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment received does not match admitted occurrences", listOf("enrichment")))
            resolved == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment resolved missing or malformed", listOf("enrichment")))
            unavailable == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment unavailable missing or malformed", listOf("enrichment")))
            skipped == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment skipped missing or malformed", listOf("enrichment")))
            else -> validateEnrichmentEquation(selectedWork, counts, received, resolved, unavailable, skipped)
        }
    }

    private fun validateEnrichmentEquation(
        selectedWork: SelectedWork,
        counts: HotSpotAccumulatorCounts,
        received: ULong,
        resolved: ULong,
        unavailable: ULong,
        skipped: ULong,
    ): AccountingStep<EnrichedWork> {
        val sum1 = checkedAdd(resolved, unavailable)
        val sum = sum1?.let { checkedAdd(it, skipped) }
        val lost = checkedAdd(unavailable, skipped)
        return when {
            sum1 == null || sum == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment sum overflow", listOf("enrichment")))
            sum != received ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("enrichment equation invalid: $resolved + $unavailable + $skipped != $received", listOf("enrichment")),
                )
            resolved != counts.resolved ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("enrichment resolved ($resolved) mismatch with local accumulator (${counts.resolved})", listOf("enrichment")),
                )
            unavailable != counts.unavailable ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown(
                        "enrichment unavailable ($unavailable) mismatch with local accumulator (${counts.unavailable})",
                        listOf("enrichment"),
                    ),
                )
            skipped != counts.skipped ->
                AccountingStep.Fail(
                    HotSpotCollectionOutcome.Unknown("enrichment skipped ($skipped) mismatch with local accumulator (${counts.skipped})", listOf("enrichment")),
                )
            lost == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("enrichment loss overflow", listOf("enrichment")))
            else -> AccountingStep.Ok(EnrichedWork(selectedWork, lost))
        }
    }

    private fun validateDefinitions(enrichedWork: EnrichedWork): AccountingStep<HotSpotCollectionOutcome> {
        val sourcesWork = enrichedWork.selectedWork.sourcesWork
        val admitted = sourcesWork.envelopeWork.retained.admitted
        val definitions = sourcesWork.sources["definitions"] as? JsonObject
        val topComplete = (definitions?.get("complete") as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull
        val finalComplete = ((definitions?.get("final") as? JsonObject)?.get("complete") as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull
        val defLost = definitions?.let { parseCanonicalOrAlias(it, "lost", "lost") }
        return when {
            definitions == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("definitions receipt missing", listOf("definitions")))
            topComplete != null && finalComplete != null && topComplete != finalComplete ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("definitions complete flags disagree", listOf("definitions")))
            (topComplete ?: finalComplete) != true ->
                AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("definitions accounting incomplete", listOf("definitions")))
            defLost == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("definitions lost missing or malformed", listOf("definitions")))
            else ->
                validateSourceIdentity("definitions", definitions, admitted.defAdmission)
                    .then { defMapId ->
                        if (!admitted.isModelOnly) {
                            AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("independent native source admission unavailable", listOf("definitions")))
                        } else {
                            reconcileTotal(ReconciledWork(enrichedWork, defLost, defMapId))
                        }
                    }
        }
    }

    private fun reconcileTotal(work: ReconciledWork): AccountingStep<HotSpotCollectionOutcome> {
        val enrichedWork = work.enrichedWork
        val selectedWork = enrichedWork.selectedWork
        val retained = selectedWork.sourcesWork.envelopeWork.retained
        val target = retained.admitted.target
        val l1 = checkedAdd(selectedWork.selectedLost, enrichedWork.enrichmentLost)
        val l2 = l1?.let { checkedAdd(it, work.defLost) }
        val totalLost = l2?.let { checkedAdd(it, retained.retentionLoss) }
        return when {
            l1 == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("total loss overflow", listOf("selected_events", "enrichment")))
            l2 == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("total loss overflow", listOf("definitions")))
            totalLost == null -> AccountingStep.Fail(HotSpotCollectionOutcome.Unknown("total loss overflow", listOf("retention")))
            else -> {
                val identities = mapOf(
                    "session" to target.sessionId,
                    "pid" to target.pid.toString(),
                    "birth" to target.startTicks.toString(),
                    "selected_events_map_id" to selectedWork.selectedMapId.toString(),
                    "definitions_map_id" to work.defMapId.toString(),
                    "model_only" to "true",
                )
                val sourceLosses = mapOf(
                    "selected_events" to selectedWork.selectedLost,
                    "enrichment" to enrichedWork.enrichmentLost,
                    "definitions" to work.defLost,
                    "retention" to retained.retentionLoss,
                )
                val outcome = if (totalLost == 0uL) {
                    HotSpotCollectionOutcome.ReconciledWithoutLoss(identities)
                } else {
                    HotSpotCollectionOutcome.ReconciledWithLoss(totalLost, sourceLosses, identities)
                }
                AccountingStep.Ok(outcome)
            }
        }
    }
}
