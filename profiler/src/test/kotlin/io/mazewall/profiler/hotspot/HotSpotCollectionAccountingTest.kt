@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.hotspot

import io.mazewall.profiler.internal.hotspot.HotSpotAccumulatorCounts
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionAccounting
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionOutcome
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceAssembler
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceDocument
import io.mazewall.profiler.internal.hotspot.HotSpotProtocolException
import io.mazewall.profiler.internal.hotspot.HotSpotReplayLimits
import io.mazewall.profiler.internal.hotspot.HotSpotSourceAdmission
import io.mazewall.profiler.internal.hotspot.HotSpotSourceAdmissionContext
import io.mazewall.profiler.internal.hotspot.HotSpotWireReceipt
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class HotSpotCollectionAccountingTest {
    @Test
    fun `positive pure-model admission baseline reconciles without loss with separately fixed expected facts`() {
        val base = validModelBaseline()
        val outcome = evalModel(base)
        assertIs<HotSpotCollectionOutcome.ReconciledWithoutLoss>(outcome)
        assertTrue(outcome.complete)
        assertTrue(outcome.lossFree)
        assertEquals("true", outcome.identities["model_only"])
        assertEquals("7", outcome.identities["selected_events_map_id"])
        assertEquals("11", outcome.identities["definitions_map_id"])

        val sourceLossFixture = validModelBaseline(selectedAttempted = 3uL, selectedReserveFailed = 1uL)
        val sourceLossOutcome = assertIs<HotSpotCollectionOutcome.ReconciledWithLoss>(evalModel(sourceLossFixture))
        assertTrue(sourceLossOutcome.complete)
        assertFalse(sourceLossOutcome.lossFree)
        assertEquals(1uL, sourceLossOutcome.totalLost)
        assertEquals(1uL, sourceLossOutcome.sourceLosses["selected_events"])

        val retLossFixture = validModelBaseline(
            selectedAttempted = 3uL,
            selectedSubmitted = 3uL,
            selectedReceived = 3uL,
            admittedOccurrences = 3uL,
            discardedOccurrences = 1uL,
            enrichReceived = 3uL,
            enrichResolved = 3uL,
        )
        val retLossOutcome = assertIs<HotSpotCollectionOutcome.ReconciledWithLoss>(evalModel(retLossFixture))
        assertTrue(retLossOutcome.complete)
        assertFalse(retLossOutcome.lossFree)
        assertEquals(1uL, retLossOutcome.totalLost)
        assertEquals(1uL, retLossOutcome.sourceLosses["retention"])
    }

    @Test
    fun `admission identity generation and finality mutations fail closed`() {
        val base = validModelBaseline()
        assertUnknown(evalModel(base, adm = base.admissionContext.copy(selectedEvents = null)), "selected_events admission absent", listOf("selected_events"))
        assertUnknown(evalModel(base, adm = base.admissionContext.copy(definitions = null)), "definitions admission absent", listOf("definitions"))
        assertUnknown(evalModel(base, pid = null), "expectedPid missing or out of valid range (1..4194304)", listOf("target"))
        assertUnknown(evalModel(base, startTicks = null), "expectedStartTicks missing", listOf("target"))

        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(selectedEvents = base.admissionContext.selectedEvents?.copy(generation = 99uL))),
            "selected_events generation mismatch: expected 99, got 1",
            listOf("selected_events"),
        )
        val selNoGenSummary = replaceSummary(
            base.summary,
            "\"selected_events\":{\"complete\":true,\"attempted\":2,\"submitted\":2,\"received\":2,\"reserve_failed\":0,\"map_id\":7,\"possible_cpus\":2,\"generation\":1",
            "\"selected_events\":{\"complete\":true,\"attempted\":2,\"submitted\":2,\"received\":2,\"reserve_failed\":0,\"map_id\":7,\"possible_cpus\":2",
        )
        assertUnknown(evalModel(base, summary = selNoGenSummary), "selected_events generation missing or malformed", listOf("selected_events"))

        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(definitions = base.admissionContext.definitions?.copy(generation = 88uL))),
            "definitions generation mismatch: expected 88, got 1",
            listOf("definitions"),
        )
        val defNoGenSummary = replaceSummary(base.summary, "\"lost\":0,\"generation\":1", "\"lost\":0")
        assertUnknown(evalModel(base, summary = defNoGenSummary), "definitions generation missing or malformed", listOf("definitions"))

        assertAdmissionFinalityAndHealthMutations(base)
    }

    private fun assertAdmissionFinalityAndHealthMutations(base: BaselineFixture) {
        val sel = base.admissionContext.selectedEvents!!
        val def = base.admissionContext.definitions!!
        for ((mutatedSel, label) in listOf(
            sel.copy(final = false) to "final",
            sel.copy(quiesced = false) to "quiesced",
            sel.copy(joined = false) to "joined",
            sel.copy(retired = false) to "retired",
        )) {
            assertUnknown(
                evalModel(base, adm = base.admissionContext.copy(selectedEvents = mutatedSel)),
                "selected_events admission not final/quiesced/joined/retired",
                listOf("selected_events"),
                label,
            )
        }
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(selectedEvents = sel.copy(coverage = false))),
            "selected_events admission coverage not established",
            listOf("selected_events"),
        )
        for ((mutatedDef, label) in listOf(
            def.copy(final = false) to "final",
            def.copy(quiesced = false) to "quiesced",
            def.copy(joined = false) to "joined",
            def.copy(retired = false) to "retired",
        )) {
            assertUnknown(
                evalModel(base, adm = base.admissionContext.copy(definitions = mutatedDef)),
                "definitions admission not final/quiesced/joined/retired",
                listOf("definitions"),
                label,
            )
        }
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(definitions = def.copy(coverage = false))),
            "definitions admission coverage not established",
            listOf("definitions"),
        )
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(selectedEvents = sel.copy(overflow = true))),
            "selected_events admission indicates overflow",
            listOf("selected_events"),
        )
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(selectedEvents = sel.copy(error = "bpf_perf_event_output failed"))),
            "selected_events admission error: bpf_perf_event_output failed",
            listOf("selected_events"),
        )
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(definitions = def.copy(overflow = true))),
            "definitions admission indicates overflow",
            listOf("definitions"),
        )
        assertUnknown(
            evalModel(base, adm = base.admissionContext.copy(definitions = def.copy(error = "worker process killed"))),
            "definitions admission error: worker process killed",
            listOf("definitions"),
        )
    }

    @Test
    fun `mandatory counter absences across sources fail closed`() {
        val base = validModelBaseline()
        for (counter in listOf("attempted", "submitted", "received", "reserve_failed")) {
            val json = replaceSummary(base.summary, "\"$counter\":", "\"stripped\":")
            val res = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, summary = json))
            assertEquals(listOf("selected_events"), res.unprovenSources)
        }

        val noEnrichRec = replaceSummary(base.summary, "\"enrichment\":{\"received\":2", "\"enrichment\":{\"stripped\":2")
        val noEnrichRecRes = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, summary = noEnrichRec))
        assertEquals(listOf("enrichment"), noEnrichRecRes.unprovenSources)

        for (counter in listOf("resolved", "unavailable", "skipped")) {
            val json = replaceSummary(base.summary, "\"$counter\":", "\"stripped\":")
            val res = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, summary = json))
            assertEquals(listOf("enrichment"), res.unprovenSources)
        }

        val defNoLost = replaceSummary(base.summary, "\"lost\":0", "\"stripped\":0")
        assertUnknown(evalModel(base, summary = defNoLost), "definitions lost missing or malformed", listOf("definitions"))
    }

    @Test
    fun `disagreeing definitions complete flags fail closed`() {
        val base = validModelBaseline()
        val conflicting = mutateSource(base.summary, "definitions") { def ->
            def["complete"] = JsonPrimitive(true)
            def["final"] = kotlinx.serialization.json.buildJsonObject {
                put("complete", JsonPrimitive(false))
            }
        }
        assertUnknown(evalModel(base, summary = conflicting), "definitions complete flags disagree", listOf("definitions"))
    }

    @Test
    fun `unpaired occurrences and wire receipt failures mark collection unknown`() {
        val base = validModelBaseline()
        val unpaired = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, counts = base.counts.copy(allPaired = false)))
        assertEquals("unpaired event/terminal records remain", unpaired.reason)

        assertUnknown(evalModel(base, receipt = base.receipt.copy(validEof = false)), "wire receipt absent or EOF invalid", listOf("wire"))
        assertUnknown(evalModel(base, receipt = null), "wire receipt absent or EOF invalid", listOf("wire"))

        val badWireHash = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, receipt = base.receipt.copy(sha256 = "f".repeat(64))))
        assertEquals(listOf("wire"), badWireHash.unprovenSources)
    }

    @Test
    fun `receipt-side finality coverage overflow and error contradictions fail closed`() {
        val base = validModelBaseline()
        for (lane in listOf("selected_events", "definitions")) {
            assertReceiptFlagsForLane(base, lane)
            assertReceiptHealthForLane(base, lane)
        }
    }

    private fun assertReceiptFlagsForLane(
        base: BaselineFixture,
        lane: String,
    ) {
        for (flag in listOf("final", "quiesced", "joined", "retired")) {
            val expectedFalseReason =
                if (flag == "final") {
                    "$lane receipt finality contradiction: expected true, got false"
                } else {
                    "$lane receipt $flag contradiction: expected true, got false"
                }
            assertUnknown(evalModel(base, summary = mutateSource(base.summary, lane) { it[flag] = JsonPrimitive(false) }), expectedFalseReason, listOf(lane))
            assertUnknown(
                evalModel(base, summary = mutateSource(base.summary, lane) { it[flag] = JsonPrimitive("true") }),
                "$lane receipt $flag missing or not boolean",
                listOf(lane),
            )
            assertUnknown(
                evalModel(base, summary = mutateSource(base.summary, lane) { it.remove(flag) }),
                "$lane receipt $flag missing or not boolean",
                listOf(lane),
            )
        }
    }

    private fun assertReceiptHealthForLane(
        base: BaselineFixture,
        lane: String,
    ) {
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["coverage"] = JsonPrimitive(false) }),
            "$lane receipt coverage contradiction: expected true, got false",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["coverage"] = JsonPrimitive("true") }),
            "$lane receipt coverage missing or not boolean",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it.remove("coverage") }),
            "$lane receipt coverage missing or not boolean",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["overflow"] = JsonPrimitive(true) }),
            "$lane receipt overflow contradiction: expected false, got true",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["overflow"] = JsonPrimitive("false") }),
            "$lane receipt overflow missing or not boolean",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it.remove("overflow") }),
            "$lane receipt overflow missing or not boolean",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["error"] = JsonPrimitive("simulated failure") }),
            "$lane receipt error: simulated failure",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it["error"] = JsonPrimitive(123) }),
            "$lane receipt error malformed or wrong type",
            listOf(lane),
        )
        assertUnknown(
            evalModel(base, summary = mutateSource(base.summary, lane) { it.remove("error") }),
            "$lane receipt error missing",
            listOf(lane),
        )
    }

    @Test
    fun `numeric table strictly rejects malformed representations and checks bounds and aliases`() {
        val base = validModelBaseline()
        val malformedCases = listOf(
            "\"1\"",
            "\"0\"",
            "-1",
            "-0",
            "1.5",
            "1e2",
            "null",
            "true",
            "false",
            "18446744073709551616",
        )
        for (bad in malformedCases) {
            val json = replaceSummary(base.summary, "\"reserve_failed\":0", "\"reserve_failed\":$bad")
            assertUnknown(
                evalModel(base, summary = json),
                "selected_events reserve_failed missing, malformed or negative",
                listOf("selected_events"),
                "bad numeric $bad",
            )
        }

        val ulongMaxStr = "18446744073709551615"
        val upperHalfRes = assertIs<HotSpotCollectionOutcome.ReconciledWithLoss>(
            evalModel(base, summary = replaceSummary(base.summary, "\"lost\":0", "\"lost\":$ulongMaxStr")),
        )
        assertEquals(ULong.MAX_VALUE, upperHalfRes.totalLost)
        assertEquals(ULong.MAX_VALUE, upperHalfRes.sourceLosses["definitions"])

        val overflowLossJson = replaceSummary(
            replaceSummary(
                replaceSummary(base.summary, "\"lost\":0", "\"lost\":$ulongMaxStr"),
                "\"attempted\":2",
                "\"attempted\":3",
            ),
            "\"reserve_failed\":0",
            "\"reserve_failed\":1",
        )
        assertUnknown(evalModel(base, summary = overflowLossJson), "total loss overflow", listOf("definitions"))
        assertUnknown(
            evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"map_id\":4294967303")),
            "selected_events map_id out of uint32 range: 4294967303",
            listOf("selected_events"),
        )
        assertUnknown(
            evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"map_id\":8")),
            "selected_events map_id mismatch: expected 7, got 8",
            listOf("selected_events"),
        )
        assertUnknown(
            evalModel(base, summary = replaceSummary(base.summary, "\"possible_cpus\":2", "\"possible_cpus\":4294967298")),
            "selected_events possible_cpus out of int32 range: 4294967298",
            listOf("selected_events"),
        )

        assertIs<HotSpotCollectionOutcome.ReconciledWithoutLoss>(evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"mapId\":7")))
        assertIs<HotSpotCollectionOutcome.ReconciledWithoutLoss>(evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"map_id\":7,\"mapId\":7")))
        val bothConflict = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"map_id\":7,\"mapId\":8")))
        assertEquals("selected_events map_id missing or malformed", bothConflict.reason)
        val malformedCanonical = assertIs<HotSpotCollectionOutcome.Unknown>(
            evalModel(base, summary = replaceSummary(base.summary, "\"map_id\":7", "\"map_id\":\"bad\",\"mapId\":7")),
        )
        assertEquals("selected_events map_id missing or malformed", malformedCanonical.reason)
    }

    @Test
    fun `retained bytes require exact ledger match independent charge and accumulator bounds`() {
        val base = validModelBaseline()
        assertIs<HotSpotCollectionOutcome.ReconciledWithoutLoss>(evalModel(base))
        for (counts in listOf(
            base.counts.copy(admittedPayloadBytes = -1),
            base.counts.copy(discardedPayloadBytes = -1),
            base.counts.copy(admittedPayloadBytes = base.counts.admittedPayloadBytes + 1),
            base.counts.copy(discardedPayloadBytes = 1),
            base.counts.copy(discardedPayloadBytes = Long.MAX_VALUE),
        )) {
            val result = assertIs<HotSpotCollectionOutcome.Unknown>(evalModel(base, counts = counts))
            assertEquals(listOf("retention"), result.unprovenSources)
        }

        val unfinished = assertIs<HotSpotCollectionOutcome.Unknown>(
            evalModel(base, receipt = base.receipt.copy(validEof = false), counts = base.counts.copy(admittedPayloadBytes = -1)),
        )
        assertEquals(listOf("wire"), unfinished.unprovenSources)

        assertUnknown(evalModel(base, counts = base.counts.copy(retainedBytes = 1025, chargedBytes = 1024)), "retainedBytes (1025) does not match independent charge (1024)", listOf("retention"))
        assertUnknown(evalModel(base, counts = base.counts.copy(retainedBytes = 1023, chargedBytes = 1024)), "retainedBytes (1023) does not match independent charge (1024)", listOf("retention"))
        assertUnknown(evalModel(base, counts = base.counts.copy(retainedBytes = 1024, chargedBytes = 1025)), "retainedBytes (1024) does not match independent charge (1025)", listOf("retention"))
        assertUnknown(evalModel(base, counts = base.counts.copy(retainedBytes = 33554433, chargedBytes = 33554433)), "retained byte charge out of valid range: 33554433", listOf("retention"))
        assertUnknown(evalModel(base, counts = base.counts.copy(retainedOccurrences = ULong.MAX_VALUE, discardedOccurrences = 1uL)), "retention occurrences count overflow", listOf("retention"))

        val rows = hotSpotProjectionRows()
        val accNormal = HotSpotEvidenceAssembler().begin()
        rows.forEach(accNormal::accept)
        val snapNormal = accNormal.finish()
        assertEquals(1, snapNormal.records.size)
        assertEquals(0uL, snapNormal.discardedOccurrences)
        assertTrue(snapNormal.retainedBytes > 0)

        val accZero = HotSpotEvidenceAssembler(HotSpotReplayLimits(maxRetainedBytes = 0)).begin()
        rows.forEach(accZero::accept)
        val snapZero = accZero.finish()
        assertEquals(0, snapZero.records.size)
        assertEquals(1uL, snapZero.discardedOccurrences)
        assertEquals(0, snapZero.retainedBytes)

        val accSmall = HotSpotEvidenceAssembler(HotSpotReplayLimits(maxRetainedBytes = 50)).begin()
        rows.forEach(accSmall::accept)
        val snapSmall = accSmall.finish()
        assertEquals(0, snapSmall.records.size)
        assertEquals(1uL, snapSmall.discardedOccurrences)
    }

    @Test
    fun `forged true report with proof-looking envelope and synthetic definitions is rejected`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        val encoded = HotSpotEvidenceDocument.encode(snapshot)
        val validSha = "c".repeat(64)

        val parsedDoc = Json.parseToJsonElement(encoded) as JsonObject
        val docMap = parsedDoc.toMutableMap()
        docMap["collectionLossComplete"] = JsonPrimitive(true)

        val origSummary = (docMap["summary"] as JsonObject).toMutableMap()
        val forgedRawAccounting = JsonObject(
            mapOf(
                "kind" to JsonPrimitive("session_summary"),
                "session_id" to JsonPrimitive(snapshot.sessionId),
                "production_accounting" to JsonObject(
                    mapOf(
                        "schema" to JsonPrimitive(1),
                        "session_id" to JsonPrimitive(snapshot.sessionId),
                        "host_pid" to JsonPrimitive(123),
                        "process_start_ticks" to JsonPrimitive(456),
                        "wire_prefix" to JsonObject(
                            mapOf(
                                "records" to JsonPrimitive(2),
                                "bytes" to JsonPrimitive(100),
                                "sha256" to JsonPrimitive(validSha),
                            ),
                        ),
                        "sources" to JsonObject(
                            mapOf(
                                "selected_events" to JsonObject(
                                    mapOf(
                                        "complete" to JsonPrimitive(true),
                                        "received" to JsonPrimitive(1),
                                        "reserve_failed" to JsonPrimitive(0),
                                        "map_id" to JsonPrimitive(7),
                                        "possible_cpus" to JsonPrimitive(1),
                                        "generation" to JsonPrimitive(1),
                                    ),
                                ),
                                "enrichment" to JsonObject(
                                    mapOf(
                                        "received" to JsonPrimitive(1),
                                        "resolved" to JsonPrimitive(1),
                                        "unavailable" to JsonPrimitive(0),
                                        "skipped" to JsonPrimitive(0),
                                    ),
                                ),
                                "definitions" to JsonObject(
                                    mapOf(
                                        "complete" to JsonPrimitive(true),
                                        "map_id" to JsonPrimitive(11),
                                        "possible_cpus" to JsonPrimitive(1),
                                        "lost" to JsonPrimitive(0),
                                        "generation" to JsonPrimitive(1),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )
        origSummary["raw"] = forgedRawAccounting
        docMap["summary"] = JsonObject(origSummary)

        val clientReceiptObj = JsonObject(
            mapOf(
                "schema" to JsonPrimitive(1),
                "records" to JsonPrimitive(2),
                "bytes" to JsonPrimitive(100),
                "validEof" to JsonPrimitive(true),
                "sha256" to JsonPrimitive(validSha),
            ),
        )
        docMap["client_receipt"] = clientReceiptObj

        val forgedText = JsonObject(docMap).toString()
        assertNotEquals(encoded, forgedText)
        val reParsed = Json.parseToJsonElement(forgedText) as JsonObject
        assertEquals(JsonPrimitive(true), reParsed["collectionLossComplete"])
        val reSummary = reParsed["summary"] as JsonObject
        assertEquals(forgedRawAccounting, reSummary["raw"])
        assertEquals(clientReceiptObj, reParsed["client_receipt"])

        val ex = assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(forgedText)
        }
        assertEquals("serialized collectionLossComplete true cannot be established from document", ex.message)
    }

    @Test
    fun `forged report with string-valued raw is rejected as malformed raw`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        val encoded = HotSpotEvidenceDocument.encode(snapshot)
        val parsedDoc = Json.parseToJsonElement(encoded) as JsonObject
        val docMap = parsedDoc.toMutableMap()
        val origSummary = (docMap["summary"] as JsonObject).toMutableMap()
        origSummary["raw"] = JsonPrimitive("malformed_string_raw")
        docMap["summary"] = JsonObject(origSummary)

        val ex = assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(JsonObject(docMap).toString())
        }
        assertEquals("missing object raw", ex.message)
    }

    @Test
    fun `document local count or byte mismatch is rejected`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        assertFalse(snapshot.collectionLossComplete)
        val encoded = HotSpotEvidenceDocument.encode(snapshot)

        val parsed1 = Json.parseToJsonElement(encoded) as JsonObject
        val docMap1 = parsed1.toMutableMap()
        val sumMap1 = (docMap1["summary"] as JsonObject).toMutableMap()
        sumMap1["received"] = JsonPrimitive(99)
        docMap1["summary"] = JsonObject(sumMap1)
        val corruptedReceived = JsonObject(docMap1).toString()
        assertNotEquals(encoded, corruptedReceived)
        assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(corruptedReceived)
        }

        val parsed2 = Json.parseToJsonElement(encoded) as JsonObject
        val docMap2 = parsed2.toMutableMap()
        val sumMap2 = (docMap2["summary"] as JsonObject).toMutableMap()
        sumMap2["resolved"] = JsonPrimitive(0)
        docMap2["summary"] = JsonObject(sumMap2)
        val corruptedTerminal = JsonObject(docMap2).toString()
        assertNotEquals(encoded, corruptedTerminal)
        assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(corruptedTerminal)
        }
    }

    @Test
    fun `legacy-false document with arithmetic overflow in terminal counts is rejected`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        assertFalse(snapshot.collectionLossComplete)
        val encoded = HotSpotEvidenceDocument.encode(snapshot)

        val parsed = Json.parseToJsonElement(encoded) as JsonObject
        val docMap = parsed.toMutableMap()
        assertEquals(JsonPrimitive(false), docMap["collectionLossComplete"])

        val sumMap = (docMap["summary"] as JsonObject).toMutableMap()
        sumMap["received"] = JsonPrimitive(1)
        sumMap["resolved"] = JsonPrimitive(ULong.MAX_VALUE.toString().toBigInteger())
        sumMap["unavailable"] = JsonPrimitive(1)
        sumMap["skipped"] = JsonPrimitive(0)
        docMap["summary"] = JsonObject(sumMap)
        docMap["discardedOccurrences"] = JsonPrimitive(0)
        val mutatedDoc = JsonObject(docMap).toString()

        val reParsed = Json.parseToJsonElement(mutatedDoc) as JsonObject
        val reParsedSummary = reParsed["summary"] as JsonObject
        assertEquals(JsonPrimitive(false), reParsed["collectionLossComplete"])
        assertEquals(JsonPrimitive(ULong.MAX_VALUE.toString().toBigInteger()), reParsedSummary["resolved"])
        assertEquals(JsonPrimitive(1), reParsedSummary["unavailable"])
        assertEquals(JsonPrimitive(0), reParsedSummary["skipped"])
        assertEquals(JsonPrimitive(1), reParsedSummary["received"])

        val ex = assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(mutatedDoc)
        }
        assertEquals("arithmetic overflow in terminal counts", ex.message)
    }

    @Test
    fun `legacy-false document with arithmetic overflow in occurrence counts is rejected`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        assertFalse(snapshot.collectionLossComplete)
        val encoded = HotSpotEvidenceDocument.encode(snapshot)

        val parsed = Json.parseToJsonElement(encoded) as JsonObject
        val docMap = parsed.toMutableMap()
        docMap["discardedOccurrences"] = JsonPrimitive(ULong.MAX_VALUE.toString().toBigInteger())
        val mutatedDoc = JsonObject(docMap).toString()

        val reParsed = Json.parseToJsonElement(mutatedDoc) as JsonObject
        assertEquals(JsonPrimitive(false), reParsed["collectionLossComplete"])
        assertEquals(JsonPrimitive(ULong.MAX_VALUE.toString().toBigInteger()), reParsed["discardedOccurrences"])

        val ex = assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(mutatedDoc)
        }
        assertEquals("arithmetic overflow in occurrence counts", ex.message)
    }

    private fun evalModel(
        base: BaselineFixture,
        summary: JsonObject = base.summary,
        receipt: HotSpotWireReceipt? = base.receipt,
        counts: HotSpotAccumulatorCounts = base.counts,
        pid: Int? = 12345,
        startTicks: ULong? = 67890uL,
        adm: HotSpotSourceAdmissionContext? = base.admissionContext,
    ): HotSpotCollectionOutcome =
        HotSpotCollectionAccounting.evaluate(
            summaryObject = summary,
            wireReceipt = receipt,
            counts = counts,
            expectedSessionId = "testsession",
            expectedPid = pid,
            expectedStartTicks = startTicks,
            physicalDrainComplete = true,
            terminalAccountingComplete = true,
            admissionContext = adm,
        )

    private fun assertUnknown(
        outcome: HotSpotCollectionOutcome,
        expectedReason: String,
        expectedSources: List<String>,
        context: String? = null,
    ) {
        val unknown = assertIs<HotSpotCollectionOutcome.Unknown>(outcome, context)
        assertEquals(expectedReason, unknown.reason, context)
        assertEquals(expectedSources, unknown.unprovenSources, context)
    }

    private fun mutateSource(
        summary: JsonObject,
        sourceName: String,
        transform: (MutableMap<String, JsonElement>) -> Unit,
    ): JsonObject {
        val root = summary.toMutableMap()
        val prod = (root["production_accounting"] as JsonObject).toMutableMap()
        val sources = (prod["sources"] as JsonObject).toMutableMap()
        val src = (sources[sourceName] as JsonObject).toMutableMap()
        transform(src)
        sources[sourceName] = JsonObject(src)
        prod["sources"] = JsonObject(sources)
        root["production_accounting"] = JsonObject(prod)
        return JsonObject(root)
    }

    private data class BaselineFixture(
        val summary: JsonObject,
        val receipt: HotSpotWireReceipt,
        val counts: HotSpotAccumulatorCounts,
        val admissionContext: HotSpotSourceAdmissionContext,
    )

    private fun replaceSummary(
        base: JsonObject,
        old: String,
        new: String,
    ): JsonObject {
        val s = base.toString()
        val target = if (s.contains(old)) old else old.replace(": ", ":")
        check(s.contains(target)) { "Pattern '$target' (from '$old') not found in summary: $s" }
        return Json.parseToJsonElement(s.replace(target, new)) as JsonObject
    }

    private fun validModelBaseline(
        sessionId: String = "testsession",
        pid: Int = 12345,
        startTicks: ULong = 67890uL,
        selectedAttempted: ULong = 2uL,
        selectedSubmitted: ULong = 2uL,
        selectedReceived: ULong = 2uL,
        selectedReserveFailed: ULong = 0uL,
        enrichReceived: ULong = 2uL,
        enrichResolved: ULong = 2uL,
        admittedOccurrences: ULong = 2uL,
        discardedOccurrences: ULong = 0uL,
    ): BaselineFixture {
        val counts = HotSpotAccumulatorCounts(
            admittedOccurrences = admittedOccurrences,
            retainedOccurrences = 2uL,
            discardedOccurrences = discardedOccurrences,
            admittedRecoveries = 1uL,
            retainedRecoveries = 1uL,
            discardedRecoveries = 0uL,
            retainedBytes = 1024,
            chargedBytes = 1024,
            admittedPayloadBytes = 1024L + if (discardedOccurrences > 0uL) 1L else 0L,
            discardedPayloadBytes = if (discardedOccurrences > 0uL) 1L else 0L,
            resolved = enrichResolved,
            unavailable = 0uL,
            skipped = 0uL,
            allPaired = true,
        )
        val receipt = HotSpotWireReceipt(
            records = 3uL,
            bytes = 100uL,
            sha256 = "a".repeat(64),
            validEof = true,
        )
        val admission = HotSpotSourceAdmissionContext(
            selectedEvents = HotSpotSourceAdmission(
                mapId = 7u,
                possibleCpus = 2,
                generation = 1uL,
                final = true,
                quiesced = true,
                joined = true,
                retired = true,
                overflow = false,
                coverage = true,
            ),
            definitions = HotSpotSourceAdmission(
                mapId = 11u,
                possibleCpus = 2,
                generation = 1uL,
                final = true,
                quiesced = true,
                joined = true,
                retired = true,
                overflow = false,
                coverage = true,
            ),
            isModelOnly = true,
        )
        val jsonStr = """
        {
            "schema_version": 1,
            "kind": "session_summary",
            "session_id": "$sessionId",
            "production_accounting": {
                "schema": 1,
                "session_id": "$sessionId",
                "host_pid": $pid,
                "process_start_ticks": $startTicks,
                "wire_prefix": { "records": 3, "bytes": 100, "sha256": "${"a".repeat(64)}" },
                "sources": {
                    "selected_events": {
                        "complete": true,
                        "attempted": $selectedAttempted,
                        "submitted": $selectedSubmitted,
                        "received": $selectedReceived,
                        "reserve_failed": $selectedReserveFailed,
                        "map_id": 7,
                        "possible_cpus": 2,
                        "generation": 1,
                        "final": true,
                        "quiesced": true,
                        "joined": true,
                        "retired": true,
                        "coverage": true,
                        "overflow": false,
                        "error": null
                    },
                    "enrichment": {
                        "received": $enrichReceived,
                        "resolved": $enrichResolved,
                        "unavailable": 0,
                        "skipped": 0
                    },
                    "definitions": {
                        "complete": true,
                        "map_id": 11,
                        "possible_cpus": 2,
                        "lost": 0,
                        "generation": 1,
                        "final": true,
                        "quiesced": true,
                        "joined": true,
                        "retired": true,
                        "coverage": true,
                        "overflow": false,
                        "error": null
                    }
                }
            }
        }
        """.trimIndent()
        return BaselineFixture(Json.parseToJsonElement(jsonStr) as JsonObject, receipt, counts, admission)
    }
}
