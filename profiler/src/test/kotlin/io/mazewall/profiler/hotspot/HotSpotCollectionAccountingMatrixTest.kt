@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.hotspot

import io.mazewall.profiler.internal.hotspot.HotSpotAccumulatorCounts
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionAccounting
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionOutcome
import io.mazewall.profiler.internal.hotspot.HotSpotSourceAdmission
import io.mazewall.profiler.internal.hotspot.HotSpotSourceAdmissionContext
import io.mazewall.profiler.internal.hotspot.HotSpotWireReceipt
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertIs

internal class HotSpotCollectionAccountingMatrixTest {
    @ParameterizedTest(name = "{0}")
    @MethodSource("unknownCases")
    fun `rejects invalid accounting inputs with Unknown`(
        name: String,
        outcome: HotSpotCollectionOutcome,
        expectedReason: String,
        expectedSources: List<String>,
    ) {
        val unknown = assertIs<HotSpotCollectionOutcome.Unknown>(outcome, name)
        assertEquals(expectedReason, unknown.reason, name)
        assertEquals(expectedSources, unknown.unprovenSources, name)
    }

    @Test
    fun `reconciles loss-free and lossy model-only runs`() {
        val lossFree = eval()
        val ok = assertIs<HotSpotCollectionOutcome.ReconciledWithoutLoss>(lossFree)
        assertEquals("sess-1", ok.identities["session"])
        assertEquals("true", ok.identities["model_only"])

        val lossySummary =
            summaryWith(
                selected = selectedJson(attempted = 5uL, submitted = 3uL, received = 3uL, reserveFailed = 2uL),
                enrichment = enrichmentJson(received = 3uL, resolved = 1uL, unavailable = 1uL, skipped = 1uL),
                definitions = definitionsJson(lost = 4uL),
            )
        val lossyCounts =
            baseCounts(
                admittedOccurrences = 3uL,
                retainedOccurrences = 2uL,
                discardedOccurrences = 1uL,
                resolved = 1uL,
                unavailable = 1uL,
                skipped = 1uL,
                retainedBytes = 10,
                chargedBytes = 10,
                admittedPayloadBytes = 15L,
                discardedPayloadBytes = 5L,
            )
        val withLoss = assertIs<HotSpotCollectionOutcome.ReconciledWithLoss>(eval(summary = lossySummary, counts = lossyCounts))
        assertEquals(9uL, withLoss.totalLost)
        assertEquals(
            mapOf("selected_events" to 2uL, "enrichment" to 2uL, "definitions" to 4uL, "retention" to 1uL),
            withLoss.sourceLosses,
        )
    }

    companion object {
        private val validSha = "a".repeat(64)
        private val validReceipt = HotSpotWireReceipt(records = 1uL, bytes = 64uL, sha256 = validSha, validEof = true)
        private val validAdmission =
            HotSpotSourceAdmission(
                mapId = 11u,
                possibleCpus = 4,
                generation = 7uL,
                final = true,
                quiesced = true,
                joined = true,
                retired = true,
                error = null,
                overflow = false,
                coverage = true,
            )
        private val validDefAdmission = validAdmission.copy(mapId = 22u, generation = 9uL)
        private val validContext = HotSpotSourceAdmissionContext(validAdmission, validDefAdmission, isModelOnly = true)

        private fun baseCounts(
            admittedOccurrences: ULong = 2uL,
            retainedOccurrences: ULong = 2uL,
            discardedOccurrences: ULong = 0uL,
            admittedRecoveries: ULong = 0uL,
            retainedRecoveries: ULong = 0uL,
            discardedRecoveries: ULong = 0uL,
            retainedBytes: Int = 10,
            resolved: ULong = 2uL,
            unavailable: ULong = 0uL,
            skipped: ULong = 0uL,
            allPaired: Boolean = true,
            chargedBytes: Int? = 10,
            admittedPayloadBytes: Long = 10L,
            discardedPayloadBytes: Long = 0L,
        ): HotSpotAccumulatorCounts =
            HotSpotAccumulatorCounts(
                admittedOccurrences = admittedOccurrences,
                retainedOccurrences = retainedOccurrences,
                discardedOccurrences = discardedOccurrences,
                admittedRecoveries = admittedRecoveries,
                retainedRecoveries = retainedRecoveries,
                discardedRecoveries = discardedRecoveries,
                retainedBytes = retainedBytes,
                resolved = resolved,
                unavailable = unavailable,
                skipped = skipped,
                allPaired = allPaired,
                chargedBytes = chargedBytes,
                admittedPayloadBytes = admittedPayloadBytes,
                discardedPayloadBytes = discardedPayloadBytes,
            )

        private fun selectedJson(
            attempted: ULong = 2uL,
            submitted: ULong = 2uL,
            received: ULong = 2uL,
            reserveFailed: ULong = 0uL,
            complete: Boolean = true,
            mapId: ULong = 11uL,
            possibleCpus: ULong = 4uL,
            generation: ULong = 7uL,
            overrides: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap(),
        ): JsonObject =
            buildJsonObject {
                put("complete", JsonPrimitive(complete))
                put("attempted", JsonPrimitive(attempted.toString().toBigInteger()))
                put("submitted", JsonPrimitive(submitted.toString().toBigInteger()))
                put("received", JsonPrimitive(received.toString().toBigInteger()))
                put("reserve_failed", JsonPrimitive(reserveFailed.toString().toBigInteger()))
                put("map_id", JsonPrimitive(mapId.toString().toBigInteger()))
                put("possible_cpus", JsonPrimitive(possibleCpus.toString().toBigInteger()))
                put("generation", JsonPrimitive(generation.toString().toBigInteger()))
                put("final", JsonPrimitive(true))
                put("quiesced", JsonPrimitive(true))
                put("joined", JsonPrimitive(true))
                put("retired", JsonPrimitive(true))
                put("coverage", JsonPrimitive(true))
                put("overflow", JsonPrimitive(false))
                put("error", JsonNull)
                overrides.forEach { (k, v) -> put(k, v) }
            }

        private fun enrichmentJson(
            received: ULong = 2uL,
            resolved: ULong = 2uL,
            unavailable: ULong = 0uL,
            skipped: ULong = 0uL,
            overrides: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap(),
        ): JsonObject =
            buildJsonObject {
                put("received", JsonPrimitive(received.toString().toBigInteger()))
                put("resolved", JsonPrimitive(resolved.toString().toBigInteger()))
                put("unavailable", JsonPrimitive(unavailable.toString().toBigInteger()))
                put("skipped", JsonPrimitive(skipped.toString().toBigInteger()))
                overrides.forEach { (k, v) -> put(k, v) }
            }

        private fun definitionsJson(
            complete: Boolean? = true,
            lost: ULong = 0uL,
            mapId: ULong = 22uL,
            possibleCpus: ULong = 4uL,
            generation: ULong = 9uL,
            overrides: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap(),
        ): JsonObject =
            buildJsonObject {
                if (complete != null) put("complete", JsonPrimitive(complete))
                put("lost", JsonPrimitive(lost.toString().toBigInteger()))
                put("map_id", JsonPrimitive(mapId.toString().toBigInteger()))
                put("possible_cpus", JsonPrimitive(possibleCpus.toString().toBigInteger()))
                put("generation", JsonPrimitive(generation.toString().toBigInteger()))
                put("final", JsonPrimitive(true))
                put("quiesced", JsonPrimitive(true))
                put("joined", JsonPrimitive(true))
                put("retired", JsonPrimitive(true))
                put("coverage", JsonPrimitive(true))
                put("overflow", JsonPrimitive(false))
                put("error", JsonNull)
                overrides.forEach { (k, v) -> put(k, v) }
            }

        private fun wireJson(
            records: ULong = 1uL,
            bytes: ULong = 64uL,
            sha256: String = validSha,
        ): JsonObject =
            buildJsonObject {
                put("records", JsonPrimitive(records.toString().toBigInteger()))
                put("bytes", JsonPrimitive(bytes.toString().toBigInteger()))
                put("sha256", JsonPrimitive(sha256))
            }

        private fun summaryWith(
            schema: kotlinx.serialization.json.JsonElement? = JsonPrimitive(1),
            sessionId: String? = "sess-1",
            hostPid: kotlinx.serialization.json.JsonElement? = JsonPrimitive(42),
            startTicks: kotlinx.serialization.json.JsonElement? = JsonPrimitive(99),
            wirePrefix: JsonObject? = wireJson(),
            selected: JsonObject? = selectedJson(),
            enrichment: JsonObject? = enrichmentJson(),
            definitions: JsonObject? = definitionsJson(),
            includeSources: Boolean = true,
        ): JsonObject =
            buildJsonObject {
                put(
                    "production_accounting",
                    buildJsonObject {
                        schema?.let { put("schema", it) }
                        sessionId?.let { put("session_id", JsonPrimitive(it)) }
                        hostPid?.let { put("host_pid", it) }
                        startTicks?.let { put("process_start_ticks", it) }
                        wirePrefix?.let { put("wire_prefix", it) }
                        if (includeSources) {
                            put(
                                "sources",
                                buildJsonObject {
                                    selected?.let { put("selected_events", it) }
                                    enrichment?.let { put("enrichment", it) }
                                    definitions?.let { put("definitions", it) }
                                },
                            )
                        }
                    },
                )
            }

        private fun eval(
            summary: JsonObject? = summaryWith(),
            receipt: HotSpotWireReceipt? = validReceipt,
            counts: HotSpotAccumulatorCounts = baseCounts(),
            sessionId: String = "sess-1",
            pid: Int? = 42,
            startTicks: ULong? = 99uL,
            drain: Boolean = true,
            terminal: Boolean = true,
            admission: HotSpotSourceAdmissionContext? = validContext,
        ): HotSpotCollectionOutcome =
            HotSpotCollectionAccounting.evaluate(
                summaryObject = summary,
                wireReceipt = receipt,
                counts = counts,
                expectedSessionId = sessionId,
                expectedPid = pid,
                expectedStartTicks = startTicks,
                physicalDrainComplete = drain,
                terminalAccountingComplete = terminal,
                admissionContext = admission,
            )

        private fun failureCase(
            name: String,
            outcome: HotSpotCollectionOutcome,
            reason: String,
            sources: List<String> = emptyList(),
        ): Arguments = Arguments.of(name, outcome, reason, sources)

        @JvmStatic
        fun unknownCases(): Stream<Arguments> = Stream.concat(targetAndRetentionCases(), envelopeAndSourceCases())

        private fun targetAndRetentionCases(): Stream<Arguments> =
            Stream.of(
                // validateTarget
                failureCase("blank session", eval(sessionId = " "), "expectedSessionId cannot be blank", listOf("target")),
                failureCase("null pid", eval(pid = null), "expectedPid missing or out of valid range (1..4194304)", listOf("target")),
                failureCase("pid too high", eval(pid = 4194305), "expectedPid missing or out of valid range (1..4194304)", listOf("target")),
                failureCase("null startTicks", eval(startTicks = null), "expectedStartTicks missing", listOf("target")),
                // validateAdmissions / validateSingleAdmission
                failureCase("null admission", eval(admission = null), "source admission context absent", listOf("sources")),
                failureCase("null selected admission", eval(admission = validContext.copy(selectedEvents = null)), "selected_events admission absent", listOf("selected_events")),
                failureCase("null def admission", eval(admission = validContext.copy(definitions = null)), "definitions admission absent", listOf("definitions")),
                failureCase(
                    "admission mapId 0",
                    eval(admission = validContext.copy(selectedEvents = validAdmission.copy(mapId = 0u))),
                    "selected_events admission mapId or possibleCpus non-positive",
                    listOf("selected_events"),
                ),
                failureCase(
                    "admission cpus 0",
                    eval(admission = validContext.copy(definitions = validDefAdmission.copy(possibleCpus = 0))),
                    "definitions admission mapId or possibleCpus non-positive",
                    listOf("definitions"),
                ),
                failureCase(
                    "admission not retired",
                    eval(admission = validContext.copy(selectedEvents = validAdmission.copy(retired = false))),
                    "selected_events admission not final/quiesced/joined/retired",
                    listOf("selected_events"),
                ),
                failureCase(
                    "admission error",
                    eval(admission = validContext.copy(selectedEvents = validAdmission.copy(error = "boom"))),
                    "selected_events admission error: boom",
                    listOf("selected_events"),
                ),
                failureCase(
                    "admission overflow",
                    eval(admission = validContext.copy(selectedEvents = validAdmission.copy(overflow = true))),
                    "selected_events admission indicates overflow",
                    listOf("selected_events"),
                ),
                failureCase(
                    "admission no coverage",
                    eval(admission = validContext.copy(selectedEvents = validAdmission.copy(coverage = false))),
                    "selected_events admission coverage not established",
                    listOf("selected_events"),
                ),
                // validateLocalRetention / validateRetainedBytes
                failureCase("drain incomplete", eval(drain = false), "physical drain incomplete"),
                failureCase("terminal incomplete", eval(terminal = false), "terminal accounting incomplete"),
                failureCase("unpaired records", eval(counts = baseCounts(allPaired = false)), "unpaired event/terminal records remain"),
                failureCase("occ overflow", eval(counts = baseCounts(retainedOccurrences = ULong.MAX_VALUE, discardedOccurrences = 1uL)), "retention occurrences count overflow", listOf("retention")),
                failureCase("occ mismatch", eval(counts = baseCounts(admittedOccurrences = 9uL)), "retention occurrence accounting mismatch", listOf("retention")),
                failureCase("rec overflow", eval(counts = baseCounts(retainedRecoveries = ULong.MAX_VALUE, discardedRecoveries = 1uL)), "retention recoveries count overflow", listOf("retention")),
                failureCase("rec mismatch", eval(counts = baseCounts(admittedRecoveries = 1uL)), "retention recovery accounting mismatch", listOf("retention")),
                failureCase(
                    "loss overflow",
                    eval(
                        counts = baseCounts(
                            admittedOccurrences = ULong.MAX_VALUE,
                            retainedOccurrences = 0uL,
                            discardedOccurrences = ULong.MAX_VALUE,
                            admittedRecoveries = 1uL,
                            retainedRecoveries = 0uL,
                            discardedRecoveries = 1uL,
                        ),
                    ),
                    "retention loss count overflow",
                    listOf("retention"),
                ),
                failureCase("charge absent", eval(counts = baseCounts(chargedBytes = null)), "independent retained byte charge absent", listOf("retention")),
                failureCase("charge mismatch", eval(counts = baseCounts(retainedBytes = 5, chargedBytes = 10)), "retainedBytes (5) does not match independent charge (10)", listOf("retention")),
                failureCase("charge range", eval(counts = baseCounts(retainedBytes = -1, chargedBytes = -1)), "retained byte charge out of valid range: -1", listOf("retention")),
                failureCase(
                    "zero retained nonzero bytes",
                    eval(counts = baseCounts(admittedOccurrences = 0uL, retainedOccurrences = 0uL, retainedBytes = 1, chargedBytes = 1)),
                    "retainedBytes must be zero when zero records are retained",
                    listOf("retention"),
                ),
            )

        private fun envelopeAndSourceCases(): Stream<Arguments> =
            Stream.of(
                // validateEnvelopeIdentity / validateEnvelopeProcess
                failureCase("null summary", eval(summary = null), "summary object absent"),
                failureCase("missing envelope", eval(summary = buildJsonObject {}), "production_accounting extension absent"),
                failureCase("missing schema", eval(summary = summaryWith(schema = null)), "production_accounting schema missing or invalid"),
                failureCase("bad schema", eval(summary = summaryWith(schema = JsonPrimitive(2))), "unsupported production_accounting schema 2"),
                failureCase("missing session", eval(summary = summaryWith(sessionId = null)), "production_accounting session_id missing"),
                failureCase("session mismatch", eval(summary = summaryWith(sessionId = "other")), "session ID mismatch: expected sess-1, got other", listOf("target")),
                failureCase("missing pid", eval(summary = summaryWith(hostPid = null)), "host_pid missing, negative or out of valid PID range in production_accounting", listOf("target")),
                failureCase("pid mismatch", eval(summary = summaryWith(hostPid = JsonPrimitive(9))), "host PID mismatch: expected 42, got 9", listOf("target")),
                failureCase("missing ticks", eval(summary = summaryWith(startTicks = null)), "process_start_ticks missing or negative in production_accounting", listOf("target")),
                failureCase("ticks mismatch", eval(summary = summaryWith(startTicks = JsonPrimitive(1))), "process start ticks mismatch: expected 99, got 1", listOf("target")),
                // validateWireAndPayload
                failureCase("null receipt", eval(receipt = null), "wire receipt absent or EOF invalid", listOf("wire")),
                failureCase("invalid eof", eval(receipt = validReceipt.copy(validEof = false)), "wire receipt absent or EOF invalid", listOf("wire")),
                failureCase("missing wire_prefix", eval(summary = summaryWith(wirePrefix = null)), "wire_prefix missing in production_accounting", listOf("wire")),
                failureCase("bad sha length", eval(summary = summaryWith(wirePrefix = wireJson(sha256 = "abcd"))), "wire_prefix sha256 malformed", listOf("wire")),
                failureCase(
                    "wire mismatch",
                    eval(summary = summaryWith(wirePrefix = wireJson(bytes = 99uL))),
                    "wire prefix mismatch: expected 1 recs/64 bytes/$validSha, got 1 recs/99 bytes/$validSha",
                    listOf("wire"),
                ),
                failureCase("neg payload", eval(counts = baseCounts(admittedPayloadBytes = -1L)), "negative payload byte count", listOf("retention")),
                failureCase(
                    "payload overflow",
                    eval(counts = baseCounts(retainedBytes = 10, chargedBytes = 10, discardedPayloadBytes = Long.MAX_VALUE)),
                    "payload byte count overflow",
                    listOf("retention"),
                ),
                failureCase("payload mismatch", eval(counts = baseCounts(admittedPayloadBytes = 99L)), "payload byte accounting mismatch", listOf("retention")),
                // validateSourcesObject / validateSelectedEvents / validateSelectedCounts
                failureCase("missing sources", eval(summary = summaryWith(includeSources = false)), "sources missing in production_accounting", listOf("selected_events", "definitions", "enrichment")),
                failureCase("missing selected", eval(summary = summaryWith(selected = null)), "selected_events receipt missing", listOf("selected_events")),
                failureCase("selected incomplete", eval(summary = summaryWith(selected = selectedJson(complete = false))), "selected_events accounting incomplete", listOf("selected_events")),
                failureCase(
                    "selected sum overflow",
                    eval(summary = summaryWith(selected = selectedJson(attempted = 1uL, submitted = ULong.MAX_VALUE, received = ULong.MAX_VALUE, reserveFailed = 1uL))),
                    "selected_events conservation sum overflow",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected conservation",
                    eval(summary = summaryWith(selected = selectedJson(attempted = 5uL))),
                    "selected_events conservation violated: attempted=5 != submitted=2 + reserve_failed=0",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected sub!=recv",
                    eval(summary = summaryWith(selected = selectedJson(attempted = 2uL, submitted = 2uL, received = 1uL))),
                    "selected_events submitted=2 != received=1",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected recv!=admitted",
                    eval(summary = summaryWith(selected = selectedJson(attempted = 3uL, submitted = 3uL, received = 3uL))),
                    "selected received does not match admitted occurrences",
                    listOf("selected_events"),
                ),
                // validateSourceIdentity / receipt facts
                failureCase(
                    "selected mapId range",
                    eval(summary = summaryWith(selected = selectedJson(mapId = UInt.MAX_VALUE.toULong() + 1uL))),
                    "selected_events map_id out of uint32 range: 4294967296",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected mapId mismatch",
                    eval(summary = summaryWith(selected = selectedJson(mapId = 99uL))),
                    "selected_events map_id mismatch: expected 11, got 99",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected cpus mismatch",
                    eval(summary = summaryWith(selected = selectedJson(possibleCpus = 8uL))),
                    "selected_events possible_cpus mismatch: expected 4, got 8",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected gen mismatch",
                    eval(summary = summaryWith(selected = selectedJson(generation = 99uL))),
                    "selected_events generation mismatch: expected 7, got 99",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected receipt error str",
                    eval(summary = summaryWith(selected = selectedJson(overrides = mapOf("error" to JsonPrimitive("eio"))))),
                    "selected_events receipt error: eio",
                    listOf("selected_events"),
                ),
                failureCase(
                    "selected receipt finality false",
                    eval(summary = summaryWith(selected = selectedJson(overrides = mapOf("final" to JsonPrimitive(false))))),
                    "selected_events receipt finality contradiction: expected true, got false",
                    listOf("selected_events"),
                ),
                // validateEnrichment / validateEnrichmentEquation
                failureCase("missing enrichment", eval(summary = summaryWith(enrichment = null)), "enrichment receipt missing", listOf("enrichment")),
                failureCase(
                    "enrichment recv mismatch",
                    eval(summary = summaryWith(enrichment = enrichmentJson(received = 5uL))),
                    "enrichment received does not match admitted occurrences",
                    listOf("enrichment"),
                ),
                failureCase(
                    "enrichment sum overflow",
                    eval(summary = summaryWith(enrichment = enrichmentJson(resolved = ULong.MAX_VALUE, unavailable = 1uL))),
                    "enrichment sum overflow",
                    listOf("enrichment"),
                ),
                failureCase("enrichment equation", eval(summary = summaryWith(enrichment = enrichmentJson(resolved = 1uL))), "enrichment equation invalid: 1 + 0 + 0 != 2", listOf("enrichment")),
                failureCase(
                    "enrichment resolved mismatch",
                    eval(summary = summaryWith(enrichment = enrichmentJson(resolved = 1uL, unavailable = 1uL))),
                    "enrichment resolved (1) mismatch with local accumulator (2)",
                    listOf("enrichment"),
                ),
                failureCase(
                    "enrichment unavailable mismatch",
                    eval(summary = summaryWith(enrichment = enrichmentJson(resolved = 1uL, unavailable = 1uL)), counts = baseCounts(resolved = 1uL, unavailable = 0uL, skipped = 1uL)),
                    "enrichment unavailable (1) mismatch with local accumulator (0)",
                    listOf("enrichment"),
                ),
                failureCase(
                    "enrichment skipped mismatch",
                    eval(summary = summaryWith(enrichment = enrichmentJson(resolved = 1uL, unavailable = 0uL, skipped = 1uL)), counts = baseCounts(resolved = 1uL, unavailable = 0uL, skipped = 0uL)),
                    "enrichment skipped (1) mismatch with local accumulator (0)",
                    listOf("enrichment"),
                ),
                // validateDefinitions / reconcileTotal
                failureCase("missing definitions", eval(summary = summaryWith(definitions = null)), "definitions receipt missing", listOf("definitions")),
                failureCase("definitions incomplete", eval(summary = summaryWith(definitions = definitionsJson(complete = false))), "definitions accounting incomplete", listOf("definitions")),
                failureCase(
                    "definitions missing lost",
                    eval(summary = summaryWith(definitions = buildJsonObject { put("complete", JsonPrimitive(true)) })),
                    "definitions lost missing or malformed",
                    listOf("definitions"),
                ),
                failureCase("definitions not model only", eval(admission = validContext.copy(isModelOnly = false)), "independent native source admission unavailable", listOf("definitions")),
                failureCase(
                    "total loss overflow def",
                    eval(
                        summary = summaryWith(
                            selected = selectedJson(attempted = ULong.MAX_VALUE, submitted = 2uL, received = 2uL, reserveFailed = ULong.MAX_VALUE - 2uL),
                            definitions = definitionsJson(lost = 3uL),
                        ),
                    ),
                    "total loss overflow",
                    listOf("definitions"),
                ),
            )
    }
}
