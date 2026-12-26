@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import io.mazewall.profiler.api.HotSpotObservationTarget
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.util.Base64

private const val MAX_LINUX_ERRNO = 4095u
private const val MAX_ARGUMENT_READ = 256
private const val EVENT_FIELDS = "session_id,event_id,cpu,sequence,host_pid,host_tid,process_start_ticks,cgroup_id," +
    "capture_boot_ns,clock_domain,event_kind,correlation_id,dirfd,flags,mode,filename,filename_bytes,register_read,argument_read,path_truncated"

/** Observable schema3 invariants from hotspot-bridge/wire; no metadata-lifetime claim. */
internal object HotSpotObservedWire {
    private enum class ObservedPayload(
        val key: String,
        val requiresEventId: Boolean,
        val requiredFields: String,
    ) {
        LIFECYCLE("lifecycle", false, "pid,clock_domain,boot_ns,runtime_profile,provider"),
        EVENT("event", true, EVENT_FIELDS),
        EVIDENCE("evidence", true, "attribution,walk,scope_lookup,provider,frames"),
        RECOVERY("recovery", true, "correlation_id,recovery_boot_ns,invalidated"),
        SUMMARY("summary", false, "enrichment,collection_health,terminal_accounting_complete"),
    }

    fun record(row: HotSpotWireRecord) {
        val value = row.objectValue
        checkHotSpotProtocol(!value.boolean("policy_eligibility"), "observations cannot be policy eligible")
        val payload = when (row.kind) {
            HotSpotRecordKind.SESSION_STARTED,
            HotSpotRecordKind.COLLECTOR_READY,
            HotSpotRecordKind.COLLECTOR_ERROR,
            -> ObservedPayload.LIFECYCLE
            HotSpotRecordKind.EVENT -> ObservedPayload.EVENT
            HotSpotRecordKind.ENRICHMENT -> ObservedPayload.EVIDENCE
            HotSpotRecordKind.RECOVERY -> ObservedPayload.RECOVERY
            HotSpotRecordKind.SESSION_SUMMARY -> ObservedPayload.SUMMARY
            HotSpotRecordKind.COLLECTOR_ATTACHED -> throw HotSpotProtocolException("unsupported observed row")
        }
        checkHotSpotProtocol(ObservedPayload.entries.count { value.containsKey(it.key) } == 1, "ambiguous row payload")
        val body = value.objectField(payload.key)
        requiredPayload(payload, body)
        checkHotSpotProtocol((row.eventId != null) == payload.requiresEventId, "invalid occurrence row shape")
        checkHotSpotProtocol(':' !in row.sessionId, "invalid session identity")
        if (payload == ObservedPayload.LIFECYCLE && row.kind != HotSpotRecordKind.COLLECTOR_ERROR) {
            checkHotSpotProtocol(!body.containsKey("errno_causes"), "compound causes require collector_error")
        }
    }

    private fun requiredPayload(
        payload: ObservedPayload,
        body: JsonObject,
    ) {
        required(body, payload.requiredFields)
        if (payload == ObservedPayload.EVIDENCE) {
            for (frame in body.array("frames")) {
                required(frame.requireJsonObject("invalid frame"), "provider_type,frame_type,function_name,function_offset,raw_position,position_domain,error_frame")
            }
        }
    }

    fun lifecycle(
        value: JsonObject,
        target: HotSpotObservationTarget,
        ready: Boolean,
    ) {
        checkHotSpotProtocol(value.ulong("boot_ns") > 0uL, "missing lifecycle timestamp")
        for ((key, expected) in listOf(
            "process_start_ticks" to target.processStartTicks.toULong(),
            "cgroup_id" to target.cgroupId.toULong(),
            "mount_namespace" to target.mountNamespace.toULong(),
        )) {
            val actual = value.optionalUlong(key) ?: 0uL
            checkHotSpotProtocol((!ready && actual == 0uL) || actual == expected, "observed lifecycle $key mismatch")
        }
        val mode = value.optionalText("validation_mode").orEmpty()
        checkHotSpotProtocol((!ready && mode.isEmpty()) || mode == "upstream_generation_checks", "unsupported observed validation mode")
        if (ready) checkHotSpotProtocol(value.optionalText("message").isNullOrEmpty() && (value.optionalUint("errno") ?: 0u) == 0u, "ready carries failure")
        value.optionalUint("errno")?.let { checkHotSpotProtocol(it <= MAX_LINUX_ERRNO, "invalid native errno") }
    }

    fun event(
        row: HotSpotWireRecord,
        target: HotSpotObservationTarget,
    ) {
        val value = row.objectValue.objectField("event")
        checkHotSpotProtocol(
            value.uint("host_pid").toInt() == target.pid.value && value.ulong("process_start_ticks") == target.processStartTicks.toULong(),
            "event target generation mismatch",
        )
        checkHotSpotProtocol(
            value.text("session_id") == row.sessionId &&
                value.text("event_id") == row.eventId &&
                value.text("clock_domain") == "CLOCK_BOOTTIME" &&
                value.text("event_kind") == "openat_handler_entry",
            "event scope mismatch",
        )
        val cpu = value.uint("cpu")
        val sequence = value.ulong("sequence")
        checkHotSpotProtocol(sequence > 0uL && row.eventId == "${row.sessionId}:$cpu:$sequence", "event sequence/identity mismatch")
        checkHotSpotProtocol(value.ulong("cgroup_id") == target.cgroupId.toULong() && value.uint("host_tid") in 1u..Int.MAX_VALUE.toUInt(), "event cgroup/thread mismatch")
        checkHotSpotProtocol(value.ulong("capture_boot_ns") > 0uL && value.ulong("correlation_id") <= Long.MAX_VALUE.toULong(), "invalid event timestamp/correlation")
        arguments(value)
    }

    private fun arguments(value: JsonObject) {
        val _ = value.signedInt("dirfd")
        val _ = value.ulong("flags")
        val _ = value.ulong("mode")
        val bytes = try {
            Base64.getDecoder().decode(value.text("filename_bytes"))
        } catch (failure: IllegalArgumentException) {
            throw HotSpotProtocolException("invalid filename bytes", failure)
        }
        checkHotSpotProtocol(value.text("filename") == bytes.toString(Charsets.UTF_8), "filename bytes mismatch")
        val registers = value.signedInt("register_read")
        val arguments = value.signedInt("argument_read")
        val validRead = if (arguments > 0) {
            arguments <= MAX_ARGUMENT_READ && arguments == bytes.size + 1 && registers == 0
        } else {
            bytes.isEmpty() && (registers == 0 || arguments == registers)
        }
        checkHotSpotProtocol(registers <= 0 && validRead, "invalid argument read accounting")
        checkHotSpotProtocol(value.boolean("path_truncated") == (arguments == MAX_ARGUMENT_READ), "filename truncation mismatch")
    }

    fun summary(
        row: HotSpotWireRecord,
        target: HotSpotObservationTarget,
    ) = HotSpotNegotiatedSummary.validate(row, target.pid.value, target.processStartTicks.toULong())

    private fun required(
        value: JsonObject,
        fields: String,
    ) {
        for (key in fields.split(',')) checkHotSpotProtocol(value[key] != null && value[key] != JsonNull, "missing/null $key")
    }
}

private fun JsonObject.signedInt(key: String): Int =
    (this[key] as? JsonPrimitive)?.takeUnless { it.isString }?.content?.toIntOrNull()
    ?: throw HotSpotProtocolException("invalid int32 $key")
