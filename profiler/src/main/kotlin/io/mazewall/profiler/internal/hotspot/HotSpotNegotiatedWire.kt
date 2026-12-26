@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

internal const val HOTSPOT_GADGET_REVISION = "7097db144ccd8dab15373f27ec98d2c3d22e4588"
internal const val HOTSPOT_PROFILER_REVISION = "ef6cf29492c8a980f889052903fa2dd0c0765cc0"
internal const val HOTSPOT_PATCH_SHA256 = "7777c1fe5021ee864e4f64634def3c3fa76258a537342f58b1732417761467fe"

internal enum class HotSpotNonCheckedReason(
    val wireValue: String,
) {
    UNKNOWN("unknown"),
    READ_ERROR("read_error"),
    IN_PROGRESS("in_progress"),
    CHANGED("changed"),
    UNSUPPORTED("unsupported"),
    REGRESSED("regressed"),
    ;

    companion object {
        private val byWireValue: Map<String, HotSpotNonCheckedReason> = entries.associateBy(HotSpotNonCheckedReason::wireValue)

        fun fromWireOrNull(wireValue: String): HotSpotNonCheckedReason? = byWireValue[wireValue]
    }
}

internal sealed interface CapturedHotSpotIdentity {
    data class NonChecked(
        val reason: HotSpotNonCheckedReason,
    ) : CapturedHotSpotIdentity

    data class Stable(
        val epoch: ULong,
    ) : CapturedHotSpotIdentity

    data class SafepointEpochChecked(
        val epoch: ULong,
    ) : CapturedHotSpotIdentity
}

internal data class NegotiatedOccurrenceIdentity(
    val cpu: UInt,
    val sequence: ULong,
    val correlationId: ULong,
    val capturedEpoch: ULong?,
)

/** Host-side wire invariants for negotiated strict (schema 2) and observed (schema 3) streams. */
internal object HotSpotNegotiatedWire {
    fun validateProvider(provider: JsonObject) {
        checkHotSpotProtocol(
            provider.text("name") == "otel-ebpf-profiler-via-gadget" &&
                provider.text("gadget_revision") == HOTSPOT_GADGET_REVISION &&
                provider.text("profiler_revision") == HOTSPOT_PROFILER_REVISION &&
                provider.text("patch_sha256") == HOTSPOT_PATCH_SHA256,
            "unsupported production provider provenance",
        )
    }

    fun validateTerminalProvider(
        evidence: JsonObject,
        attribution: HotSpotAttribution,
        expectation: HotSpotCaptureExpectation,
    ) {
        val rawProvider = evidence["provider"]
        val hasProvider = rawProvider != null && rawProvider != JsonNull
        if (expectation is HotSpotCaptureExpectation.Observed || attribution == HotSpotAttribution.EVENT_CORRELATED) {
            checkHotSpotProtocol(hasProvider, "correlated evidence lacks provider provenance")
        }
        if (hasProvider) {
            validateProvider(evidence.objectField("provider"))
        }
    }

    fun validateHotSpotIdentity(
        identity: JsonObject?,
        terminal: Boolean,
        expectation: HotSpotCaptureExpectation,
    ): CapturedHotSpotIdentity? {
        if (identity == null) return null
        if (expectation is HotSpotCaptureExpectation.Strict) {
            checkHotSpotProtocol(
                identity.optionalText("profile") == expectation.runtimeProfile,
                "HotSpot identity profile mismatch",
            )
        }
        val state = identity.text("state")
        HotSpotNonCheckedReason.fromWireOrNull(state)?.let { reason ->
            return CapturedHotSpotIdentity.NonChecked(reason)
        }
        val checked = when (state) {
            "safepoint_epoch_checked" -> {
                checkHotSpotProtocol(terminal, "captured HotSpot identity cannot be checked")
                true
            }
            "stable" -> false
            else -> throw HotSpotProtocolException("unknown HotSpot identity state $state")
        }
        val epoch = identity.optionalUlong("epoch")
            ?: throw HotSpotProtocolException("invalid stable/checked HotSpot epoch")
        checkHotSpotProtocol(
            (epoch and 1uL) == 0uL && epoch <= Long.MAX_VALUE.toULong(),
            "invalid stable/checked HotSpot epoch",
        )
        if (identity.containsKey("read_error")) {
            val readError = (identity["read_error"] as? JsonPrimitive)
                ?.takeUnless { it.isString }
                ?.content
                ?.toLongOrNull()
            checkHotSpotProtocol(readError == 0L, "invalid stable/checked HotSpot epoch")
        }
        return if (checked) CapturedHotSpotIdentity.SafepointEpochChecked(epoch) else CapturedHotSpotIdentity.Stable(epoch)
    }

    fun validateEventOccurrence(
        row: HotSpotWireRecord,
        eventObj: JsonObject,
        mapped: HotSpotEvent,
        expectation: HotSpotCaptureExpectation,
    ): NegotiatedOccurrenceIdentity {
        checkHotSpotProtocol(':' !in row.sessionId, "invalid session identity")
        val cpu = eventObj.uint("cpu")
        val sequence = eventObj.ulong("sequence")
        checkHotSpotProtocol(
            sequence > 0uL && row.eventId == "${row.sessionId}:$cpu:$sequence",
            "event sequence/identity mismatch",
        )
        checkHotSpotProtocol(
            mapped.captureBootNanos > 0uL && mapped.correlationId <= Long.MAX_VALUE.toULong(),
            "invalid event timestamp/correlation",
        )
        eventObj.uint("host_tid").let {
            checkHotSpotProtocol(it in 1u..Int.MAX_VALUE.toUInt(), "invalid host thread identifier")
        }
        val rawIdentity = eventObj["hotspot_identity"]
        val parsedIdentity =
            if (rawIdentity != null && rawIdentity != JsonNull) {
                validateHotSpotIdentity(eventObj.objectField("hotspot_identity"), terminal = false, expectation)
            } else {
                null
            }
        val capturedEpoch =
            if (expectation is HotSpotCaptureExpectation.Strict && parsedIdentity is CapturedHotSpotIdentity.Stable) {
                parsedIdentity.epoch
            } else {
                null
            }
        return NegotiatedOccurrenceIdentity(cpu, sequence, mapped.correlationId, capturedEpoch)
    }

    fun validateTerminalOccurrence(
        evidenceObj: JsonObject,
        evidence: HotSpotStackEvidence,
        binding: NegotiatedOccurrenceIdentity,
        expectation: HotSpotCaptureExpectation,
    ) {
        validateTerminalProvider(evidenceObj, evidence.attribution, expectation)
        val rawIdentity = evidenceObj["hotspot_identity"]
        val terminalIdentity =
            if (rawIdentity != null && rawIdentity != JsonNull) {
                validateHotSpotIdentity(evidenceObj.objectField("hotspot_identity"), terminal = true, expectation)
            } else {
                null
            }
        if (evidence.attribution == HotSpotAttribution.EVENT_CORRELATED) {
            checkHotSpotProtocol(binding.correlationId > 0uL, "resolved evidence lacks correlation")
            if (expectation is HotSpotCaptureExpectation.Strict) {
                checkHotSpotProtocol(
                    binding.capturedEpoch != null &&
                        terminalIdentity is CapturedHotSpotIdentity.SafepointEpochChecked &&
                        terminalIdentity.epoch == binding.capturedEpoch,
                    "strict terminal does not match captured HotSpot epoch",
                )
            }
        }
    }
}
