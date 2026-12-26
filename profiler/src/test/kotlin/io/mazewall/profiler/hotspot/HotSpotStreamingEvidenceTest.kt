@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.hotspot

import io.mazewall.profiler.internal.hotspot.HotSpotAccumulatorCounts
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionAccounting
import io.mazewall.profiler.internal.hotspot.HotSpotCollectionOutcome
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceAssembler
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceDocument
import io.mazewall.profiler.internal.hotspot.HotSpotProtocol
import io.mazewall.profiler.internal.hotspot.HotSpotProtocolException
import io.mazewall.profiler.internal.hotspot.HotSpotReplayLimits
import io.mazewall.profiler.internal.hotspot.HotSpotWireReader
import io.mazewall.profiler.internal.hotspot.HotSpotWireReceipt
import io.mazewall.profiler.internal.hotspot.HotSpotWireRecord
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

internal fun hotSpotProjectionRows(): List<HotSpotWireRecord> {
    val rows = mutableListOf<HotSpotWireRecord>()
    requireNotNull(HotSpotStreamingEvidenceTest::class.java.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { input ->
        HotSpotWireReader(HotSpotReplayLimits()).read(input, rows::add)
    }
    return rows
}

class HotSpotStreamingEvidenceTest {
    @Test
    fun `partial snapshots distinguish pending records from retention loss and remain immutable`() {
        val rows = rows()
        val accumulator = HotSpotEvidenceAssembler().begin()
        accumulator.accept(rows[0])
        val pending = accumulator.snapshot()
        assertFalse(pending.finalized)
        assertFalse(pending.terminalAccountingComplete)
        assertEquals(1uL, pending.pendingOccurrences)
        assertEquals(0uL, pending.discardedOccurrences)
        accumulator.accept(rows[1])
        val paired = accumulator.snapshot()
        assertEquals(1, paired.records.size)
        assertEquals(0uL, paired.pendingOccurrences)
        assertEquals(0, pending.records.size)
        accumulator.accept(rows[2])
        assertTrue(accumulator.finish().finalized)
        assertFalse(paired.finalized)
    }

    @Test
    fun `retention cap continues terminal accounting while final evidence reports loss of retained records`() {
        val accumulator = HotSpotEvidenceAssembler(HotSpotReplayLimits(maxRetainedOccurrences = 0)).begin()
        rows().forEach(accumulator::accept)
        val final = accumulator.finish()
        assertEquals(0, final.records.size)
        assertEquals(1uL, final.discardedOccurrences)
        assertTrue(final.terminalAccountingComplete)
        assertFalse(final.retentionComplete)
    }

    @Test
    fun `EOF cannot finalize pending or summaryless evidence`() {
        val accumulator = HotSpotEvidenceAssembler().begin()
        accumulator.accept(rows()[0])
        assertFailsWith<IllegalArgumentException> { accumulator.finish() }
    }

    @Test
    fun `final summary uses the assembler summary object rather than a wire envelope`() {
        val accumulator = HotSpotEvidenceAssembler().begin()
        rows().forEach(accumulator::accept)
        assertFalse(HotSpotProtocol(123, 456uL).summaryEvent(accumulator.finish()).healthy)
    }

    @Test
    fun `valid prefix receipt computes exact prefix records, bytes and sha256`() {
        val rawBytes = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { it.readBytes() }
        val lines = rawBytes.toString(Charsets.UTF_8).split("\n").filter { it.isNotBlank() }
        val prefixBytes = (lines[0] + "\n" + lines[1] + "\n").toByteArray(Charsets.UTF_8)
        val expectedSha = MessageDigest.getInstance("SHA-256").digest(prefixBytes).joinToString("") { "%02x".format(it) }
        val receipt = HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(rawBytes)) { }
        assertEquals(2uL, receipt.records)
        assertEquals(2139uL, receipt.bytes)
        assertEquals(prefixBytes.size.toULong(), receipt.bytes)
        assertEquals("ae6cc748e937db293cbce043a6bed51bf2834702bc519faaf72c94afdc93046c", receipt.sha256)
        assertEquals(expectedSha, receipt.sha256)
        assertTrue(receipt.validEof)

        val snapshot = HotSpotEvidenceAssembler().read(ByteArrayInputStream(rawBytes))
        assertFalse(snapshot.collectionLossComplete)
        val encoded = HotSpotEvidenceDocument.encode(snapshot)
        val decoded = HotSpotEvidenceDocument.decode(encoded)
        assertFalse(decoded.collectionLossComplete)
    }

    @Test
    fun `altered raw byte in stream changes delivered wire prefix hash`() {
        val rawBytes = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { it.readBytes() }
        val receipt = HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(rawBytes)) { }

        val alteredBytes = rawBytes.copyOf()
        val targetPattern = "/fixture/".toByteArray(Charsets.UTF_8)
        val idx = (0 until alteredBytes.size - targetPattern.size).first { i ->
            targetPattern.indices.all { j -> alteredBytes[i + j] == targetPattern[j] }
        } +
            targetPattern.size
        alteredBytes[idx] = (alteredBytes[idx].toInt() xor 1).toByte()

        val alteredReceipt = HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(alteredBytes)) { }
        assertNotEquals(receipt.sha256, alteredReceipt.sha256)
        assertEquals(receipt.bytes, alteredReceipt.bytes)
        assertEquals(receipt.records, alteredReceipt.records)
    }

    @Test
    fun `altered structural byte in stream triggers parser oracle rejection`() {
        val rawBytes = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { it.readBytes() }
        val alteredBytes = rawBytes.copyOf()
        alteredBytes[0] = 'X'.code.toByte()
        assertFailsWith<HotSpotProtocolException> {
            HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(alteredBytes)) { }
        }
    }

    @Test
    fun `appended record after final summary is rejected`() {
        val rawBytes = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { it.readBytes() }
        val lines = rawBytes.toString(Charsets.UTF_8).split("\n").filter { it.isNotBlank() }
        val appended = rawBytes + (lines[0] + "\n").toByteArray(Charsets.UTF_8)
        assertFailsWith<HotSpotProtocolException> {
            HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(appended)) { }
        }
    }

    @Test
    fun `missing summary fails validEof and prevents finalization`() {
        val rawBytes = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use { it.readBytes() }
        val lines = rawBytes.toString(Charsets.UTF_8).split("\n").filter { it.isNotBlank() }
        val prefixOnly = (lines[0] + "\n" + lines[1] + "\n").toByteArray(Charsets.UTF_8)
        val records = mutableListOf<HotSpotWireRecord>()
        val receiptWithoutSummary = HotSpotWireReader(HotSpotReplayLimits()).read(ByteArrayInputStream(prefixOnly), records::add)
        assertFalse(receiptWithoutSummary.validEof)

        val accumulator = HotSpotEvidenceAssembler().begin()
        records.forEach(accumulator::accept)
        assertFailsWith<HotSpotProtocolException> {
            accumulator.finish(receiptWithoutSummary)
        }
    }

    @Test
    fun `retention0 with positive delivery admits pairs and classifies discards`() {
        val limits = HotSpotReplayLimits(maxRetainedOccurrences = 0)
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler(limits).read(it)
        }
        assertTrue(snapshot.records.isEmpty())
        assertEquals(1uL, snapshot.discardedOccurrences)
        assertTrue(snapshot.terminalAccountingComplete)
        assertFalse(snapshot.retentionComplete)
        assertTrue(snapshot.finalized)
    }

    @Test
    fun `forged true report without proof envelope is rejected`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        val encoded = HotSpotEvidenceDocument.encode(snapshot)
        val parsed = Json.parseToJsonElement(encoded) as JsonObject
        val forged = JsonObject(
            parsed.toMutableMap().apply {
            put("collectionLossComplete", JsonPrimitive(true))
        },
        ).toString()
        assertNotEquals(encoded, forged)
        assertFailsWith<HotSpotProtocolException> {
            HotSpotEvidenceDocument.decode(forged)
        }
    }

    @Test
    fun `genuine projection fixture honestly reports definitions lane unproven and collectionLossComplete false`() {
        val snapshot = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        assertFalse(snapshot.collectionLossComplete)
        val accounting = snapshot.collectionAccounting
        assertTrue(accounting is HotSpotCollectionOutcome.Unknown)
        assertFalse(snapshot.summary.physicalDrainComplete)

        // Even with physical drain and terminal accounting complete and target facts, absent definition admission keeps definitions unproven
        val rawSummaryObj = Json.parseToJsonElement(snapshot.summary.rawJson) as JsonObject
        val drainCompleteAccounting = HotSpotCollectionAccounting.evaluate(
            summaryObject = rawSummaryObj,
            wireReceipt = HotSpotWireReceipt(records = 1uL, bytes = 100uL, sha256 = "c".repeat(64), validEof = true),
            counts = HotSpotAccumulatorCounts(
                admittedOccurrences = 1uL,
                retainedOccurrences = 1uL,
                discardedOccurrences = 0uL,
                admittedRecoveries = 0uL,
                retainedRecoveries = 0uL,
                discardedRecoveries = 0uL,
                retainedBytes = 100,
                chargedBytes = 100,
                admittedPayloadBytes = 100,
                discardedPayloadBytes = 0,
                resolved = 1uL,
                unavailable = 0uL,
                skipped = 0uL,
                allPaired = true,
            ),
            expectedSessionId = snapshot.sessionId,
            expectedPid = 12345,
            expectedStartTicks = 67890uL,
            physicalDrainComplete = true,
            terminalAccountingComplete = true,
        )
        assertTrue(drainCompleteAccounting is HotSpotCollectionOutcome.Unknown)
        assertEquals("source admission context absent", drainCompleteAccounting.reason)
        assertEquals(listOf("sources"), drainCompleteAccounting.unprovenSources)
    }

    @Test
    fun `pending occurrence without terminal prevents finalization`() {
        val rows = rows()
        val accumulator = HotSpotEvidenceAssembler().begin()
        accumulator.accept(rows[0])
        val summaryRecord = rows[2]
        accumulator.accept(summaryRecord)
        assertFailsWith<HotSpotProtocolException> {
            accumulator.finish()
        }
    }

    @Test
    fun `receipt document rejects malformed fields and cannot establish true`() {
        val evidence = checkNotNull(javaClass.getResourceAsStream("/hotspot/measured-event-projection.jsonl")).use {
            HotSpotEvidenceAssembler().read(it)
        }
        val root = Json.parseToJsonElement(HotSpotEvidenceDocument.encode(evidence)) as JsonObject
        val bundle = root.getValue("collectionReceipt") as JsonObject
        val counts = bundle.getValue("counts") as JsonObject
        val wire = bundle.getValue("wireReceipt") as JsonObject

        fun withBundle(value: JsonObject): String =
            JsonObject(
            root.toMutableMap().apply {
            put("collectionReceipt", value)
        },
        ).toString()

        fun changeCount(
            key: String,
            value: JsonElement,
        ): String =
            withBundle(
            JsonObject(
                bundle.toMutableMap().apply {
            put("counts", JsonObject(counts.toMutableMap().apply { put(key, value) }))
        },
            ),
        )

        fun changeWire(
            key: String,
            value: JsonElement,
        ): String =
            withBundle(
            JsonObject(
                bundle.toMutableMap().apply {
            put("wireReceipt", JsonObject(wire.toMutableMap().apply { put(key, value) }))
        },
            ),
        )
        val invalid = listOf(
            changeCount("admittedOccurrences", JsonPrimitive(-1)),
            changeCount("admittedOccurrences", JsonPrimitive("1")),
            changeCount("admittedOccurrences", Json.parseToJsonElement("1.5")),
            changeCount("admittedOccurrences", JsonPrimitive("18446744073709551616".toBigInteger())),
            changeCount("retainedBytes", JsonPrimitive("2147483648".toBigInteger())),
            changeCount("chargedBytes", JsonPrimitive("2147483648".toBigInteger())),
            changeCount("admittedPayloadBytes", JsonPrimitive("9223372036854775808".toBigInteger())),
            changeCount("discardedPayloadBytes", JsonPrimitive(-1)),
            changeCount("admittedPayloadBytes", JsonPrimitive("1")),
            changeCount("admittedPayloadBytes", Json.parseToJsonElement("1.5")),
            changeCount("admittedPayloadBytes", JsonPrimitive(0)),
            changeCount("allPaired", JsonPrimitive("true")),
            changeCount("retainedOccurrences", JsonPrimitive(0)),
            changeWire("records", JsonPrimitive(-1)),
            changeWire("sha256", JsonPrimitive("A".repeat(64))),
            changeWire("sha256", JsonPrimitive("a".repeat(63))),
            changeWire("validEof", JsonPrimitive("false")),
            withBundle(JsonObject(bundle.toMutableMap().apply { put("schema", JsonPrimitive(2)) })),
            withBundle(JsonObject(bundle.toMutableMap().apply { put("schema", JsonPrimitive("1")) })),
        )
        invalid.forEach { text -> assertFailsWith<HotSpotProtocolException> { HotSpotEvidenceDocument.decode(text) } }
        val withoutCharge = HotSpotEvidenceDocument.decode(changeCount("chargedBytes", JsonNull))
        assertEquals(null, checkNotNull(withoutCharge.collectionReceipt).counts.chargedBytes)
        assertFalse(withoutCharge.collectionLossComplete)
        val legacy = JsonObject(root.toMutableMap().apply { remove("collectionReceipt") })
        assertEquals(null, HotSpotEvidenceDocument.decode(legacy.toString()).collectionReceipt)
        assertFalse(HotSpotEvidenceDocument.decode(legacy.toString()).collectionLossComplete)
        val claimedOwner = JsonObject(
            root.toMutableMap().apply {
            put("model_only", JsonPrimitive(true))
            put("source_owner", JsonPrimitive("claimed"))
        },
        )
        assertFalse(HotSpotEvidenceDocument.decode(claimedOwner.toString()).collectionLossComplete)
        for (candidate in listOf(root, legacy, claimedOwner)) {
            val forged = JsonObject(candidate.toMutableMap().apply { put("collectionLossComplete", JsonPrimitive(true)) })
            assertFailsWith<HotSpotProtocolException> { HotSpotEvidenceDocument.decode(forged.toString()) }
        }
    }

    @Test
    fun `pending receipt preserves maximum scalar domains without asserting final conservation`() {
        val acc = HotSpotEvidenceAssembler().begin()
        acc.accept(rows().first())
        val root = Json.parseToJsonElement(HotSpotEvidenceDocument.encode(acc.snapshot())) as JsonObject
        val bundle = root.getValue("collectionReceipt") as JsonObject
        val counts = bundle.getValue("counts") as JsonObject
        val maxCounts = JsonObject(
            counts.toMutableMap().apply {
            put("admittedOccurrences", JsonPrimitive("18446744073709551615".toBigInteger()))
            put("admittedPayloadBytes", JsonPrimitive(Long.MAX_VALUE))
            put("chargedBytes", JsonPrimitive(Int.MAX_VALUE))
        },
        )
        val wire = JsonObject(
            mapOf(
            "records" to JsonPrimitive("18446744073709551615".toBigInteger()),
            "bytes" to JsonPrimitive("18446744073709551615".toBigInteger()),
            "sha256" to JsonPrimitive("a".repeat(64)),
            "validEof" to JsonPrimitive(false),
        ),
        )
        val changedBundle = JsonObject(
            bundle.toMutableMap().apply {
            put("counts", maxCounts)
            put("wireReceipt", wire)
        },
        )
        val changed = JsonObject(root.toMutableMap().apply { put("collectionReceipt", changedBundle) })
        val decoded = HotSpotEvidenceDocument.decode(changed.toString())
        val result = checkNotNull(decoded.collectionReceipt)
        assertEquals(ULong.MAX_VALUE, result.counts.admittedOccurrences)
        assertEquals(Long.MAX_VALUE, result.counts.admittedPayloadBytes)
        assertEquals(Int.MAX_VALUE, result.counts.chargedBytes)
        assertEquals(ULong.MAX_VALUE, checkNotNull(result.wireReceipt).bytes)
        assertFalse(decoded.finalized)
        assertFalse(decoded.collectionLossComplete)
        assertEquals(result, HotSpotEvidenceDocument.decode(HotSpotEvidenceDocument.encode(decoded)).collectionReceipt)
    }

    private fun rows(): List<HotSpotWireRecord> = hotSpotProjectionRows()
}
