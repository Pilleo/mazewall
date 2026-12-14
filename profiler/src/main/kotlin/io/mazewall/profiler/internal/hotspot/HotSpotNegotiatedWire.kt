package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

internal const val HOTSPOT_GADGET_REVISION = "7097db144ccd8dab15373f27ec98d2c3d22e4588"
internal const val HOTSPOT_PROFILER_REVISION = "ef6cf29492c8a980f889052903fa2dd0c0765cc0"
internal const val HOTSPOT_PATCH_SHA256 = "22f66bf56bb3b9a00c47186a53bff07ab932ca48dff8b3900666348685ff5035"

internal data class CapturedHotSpotIdentity(
    val state: String,
    val epoch: ULong?,
)

internal data class NegotiatedOccurrenceIdentity(
    val cpu: UInt,
    val sequence: ULong,
    val correlationId: ULong,
    val capturedEpoch: ULong?,
)

/** Host-side wire invariants for negotiated strict (schema 2) and observed (schema 3) streams. */
internal object HotSpotNegotiatedWire {
    private val nonCheckedIdentityStates = setOf(
        "unknown",
        "read_error",
        "in_progress",
        "changed",
        "unsupported",
        "regressed",
    )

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
        attribution: String,
        expectation: HotSpotCaptureExpectation,
    ) {
        val rawProvider = evidence["provider"]
        val hasProvider = rawProvider != null && rawProvider != JsonNull
        if (expectation is HotSpotCaptureExpectation.Observed || attribution == "event_correlated") {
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
        if (state in nonCheckedIdentityStates) {
            return CapturedHotSpotIdentity(state, epoch = null)
        }
        if (state == "safepoint_epoch_checked") {
            checkHotSpotProtocol(terminal, "captured HotSpot identity cannot be checked")
        } else {
            checkHotSpotProtocol(state == "stable", "unknown HotSpot identity state $state")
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
        return CapturedHotSpotIdentity(state, epoch)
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
            if (expectation is HotSpotCaptureExpectation.Strict && parsedIdentity?.state == "stable") {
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
        if (evidence.attribution == "event_correlated") {
            checkHotSpotProtocol(binding.correlationId > 0uL, "resolved evidence lacks correlation")
            if (expectation is HotSpotCaptureExpectation.Strict) {
                checkHotSpotProtocol(
                    binding.capturedEpoch != null &&
                        terminalIdentity != null &&
                        terminalIdentity.state == "safepoint_epoch_checked" &&
                        terminalIdentity.epoch == binding.capturedEpoch,
                    "strict terminal does not match captured HotSpot epoch",
                )
            }
        }
    }
}
