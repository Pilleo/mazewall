@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private const val MAX_PENDING = 1024uL
private const val MAX_PENDING_BYTES = 16777216uL
private const val UNKNOWN_LANE_COUNT = 4

/** Summary finality and selected-accounting checks shared across negotiated schema 2 and schema 3 streams. */
internal object HotSpotNegotiatedSummary {
    fun validate(
        row: HotSpotWireRecord,
        expectedPid: Int?,
        expectedStartTicks: ULong?,
    ) {
        val value = row.objectValue.objectField("summary")
        val stats = value.objectField("enrichment")
        val terminal = checkedSum(checkedSum(stats.ulong("resolved"), stats.ulong("unavailable")), stats.ulong("skipped"))
        checkHotSpotProtocol(
            terminal == stats.ulong("received") && value.boolean("terminal_accounting_complete"),
            "incomplete terminal accounting",
        )
        checkHotSpotProtocol(
            stats.ulong("max_pending") <= MAX_PENDING && stats.ulong("max_pending_payload_bytes") <= MAX_PENDING_BYTES,
            "enrichment budget exceeded",
        )
        val reserveFailed = validateSelectedAccounting(row, value.objectField("selected_event_accounting"), expectedPid, expectedStartTicks, stats.ulong("received"), terminal)
        validateFinality(value, reserveFailed)
    }

    private fun validateSelectedAccounting(
        row: HotSpotWireRecord,
        selected: JsonObject,
        expectedPid: Int?,
        expectedStartTicks: ULong?,
        received: ULong,
        terminal: ULong,
    ): ULong {
        val hostPid = selected.uint("host_pid").toInt()
        val startTicks = selected.ulong("process_start_ticks")
        checkHotSpotProtocol(
            selected.ulong("schema_version") == 1uL &&
                selected.text("scope") == "owned_openat_handler_entry" &&
                selected.text("session_id") == row.sessionId &&
                (if (expectedPid != null) hostPid == expectedPid else hostPid > 0) &&
                (if (expectedStartTicks != null) startTicks == expectedStartTicks else startTicks > 0uL),
            "selected accounting target mismatch",
        )
        checkHotSpotProtocol(
            selected.uint("map_id") > 0u &&
                selected.uint("possible_cpus") > 0u &&
                selected.boolean("complete") &&
                selected.optionalText("reason").isNullOrEmpty(),
            "incomplete selected accounting",
        )
        val attempted = selected.ulong("attempted")
        val submitted = selected.ulong("submitted")
        val reserveFailed = attempted - submitted
        checkHotSpotProtocol(
            submitted <= attempted &&
                selected.ulong("reserve_failed") == reserveFailed &&
                selected.ulong("received") <= submitted &&
                selected.ulong("received") == received &&
                selected.ulong("terminals") == terminal,
            "selected accounting equations mismatch",
        )
        return reserveFailed
    }

    private fun validateFinality(
        value: JsonObject,
        reserveFailed: ULong,
    ) {
        val event = value.objectField("event_finalization_observation")
        val definition = value.objectField("definition_stop_observation")
        checkHotSpotProtocol(
            event.text("scope") == "owned_openat_event_ring" &&
                event.text("phase") == "resources_retired" &&
                event.text("stop_cause") == "request" &&
                event.optionalText("error").isNullOrEmpty(),
            "invalid event finalization scope",
        )
        checkHotSpotProtocol(
            listOf("producers_quiesced", "buffer_drained", "receiver_joined", "final_counter_read", "resources_retired").all { event.boolean(it) } &&
                !event.boolean("background_loss_sampler_started") &&
                event.ulong("native_reserve_failures") == reserveFailed,
            "event owner not retired",
        )
        checkHotSpotProtocol(
            listOf("reader_stopped", "consumer_stopped", "buffers_drained", "auxiliary_stopped").all { definition.boolean(it) } &&
                definition.text("semantics") == "owned_definition_perf_drained_partial_loss_snapshot",
            "definition owner not retired",
        )
        val loss = value.objectField("event_loss_observation")
        checkHotSpotProtocol(
            loss.ulong("observed") == reserveFailed &&
                loss.text("semantics") == "quiescent_native_reserve_failures_partial_snapshot",
            "final loss mismatch",
        )
        validateGlobalLoss(value, event, loss)
    }

    private fun validateGlobalLoss(
        value: JsonObject,
        event: JsonObject,
        loss: JsonObject,
    ) {
        checkHotSpotProtocol(
            !event.boolean("loss_complete") &&
                !loss.boolean("complete") &&
                value.text("collection_health") in setOf("partial", "unknown") &&
                !value.containsKey("event_loss") &&
                !value.containsKey("definition_loss"),
            "unsupported global loss claim",
        )
        if (value.containsKey("definition_reader_observation")) {
            val reader = value.objectField("definition_reader_observation")
            for (key in listOf("lost", "no_data", "read_error")) {
                val _ = reader.ulong(key)
            }
            checkHotSpotProtocol(reader.ulong("buffer_bytes_per_cpu") <= Long.MAX_VALUE.toULong(), "invalid definition buffer size")
            val _ = reader.text("semantics")
            checkHotSpotProtocol(!reader.boolean("complete"), "unsupported definition completeness")
        }
        val lanes = value.array("unproven_collection_sources").map { (it as? JsonPrimitive)?.takeIf { item -> item.isString }?.content }
        checkHotSpotProtocol(
            lanes.size == UNKNOWN_LANE_COUNT && lanes.toSet() == setOf("definitions", "enrichment", "wire", "retention"),
            "unknown collection lanes omitted",
        )
        checkHotSpotProtocol(!value.containsKey("errors") || value.array("errors").isEmpty(), "collector summary contains errors")
    }

    private fun checkedSum(
        a: ULong,
        b: ULong,
    ): ULong {
        checkHotSpotProtocol(b <= ULong.MAX_VALUE - a, "terminal accounting overflow")
        return a + b
    }
}
