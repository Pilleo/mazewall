package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Closed ADT representing one JSONL record emitted by KernelHound's `ResilienceSuiteRecorder`. */
internal sealed interface ResilienceEventRecord {
    data class ScopeOpen(
        val scopeId: Long,
        val scopeName: String,
        val forbidFdLeaks: Boolean,
        val forbidThreadLeaks: Boolean,
        val forbidNativeThreadLeaks: Boolean,
    ) : ResilienceEventRecord

    data class ScopeClose(
        val scopeId: Long,
        val scopeName: String,
    ) : ResilienceEventRecord

    data class Observation(
        val scopeId: Long,
        val syscall: String,
        val syscallNumber: Int,
        val tid: Int,
        val logicalThreadId: Long,
        val isVirtual: Boolean,
        val afterScopeClose: Boolean,
        val path: String?,
        val secondaryPath: String?,
        val fdKind: String?,
        val matchedFrame: String? = null,
        val stackTrace: List<RuntimeStackFrame> = emptyList(),
    ) : ResilienceEventRecord

    data class FaultDelivered(
        val scopeId: Long,
        val syscall: String,
        val errno: Int,
        val errnoName: String,
        val tid: Int,
        val threadName: String,
        val isVirtual: Boolean,
        val target: String?,
        val matchedFrame: String?,
        val stackTrace: List<RuntimeStackFrame> = emptyList(),
    ) : ResilienceEventRecord

    data class Violation(
        val scopeId: Long,
        val rule: String,
        val syscall: String,
        val syscallNumber: Int,
        val tid: Int,
        val afterScopeClose: Boolean,
        val detail: String,
    ) : ResilienceEventRecord

    data class SessionEnd(
        val pid: Long,
        val truncated: Boolean,
        val droppedObservationCount: Long,
    ) : ResilienceEventRecord
}

/** Parsed contents of a single `kernelhound-resilience-events-{pid}.jsonl` file. */
internal data class ParsedResilienceEventFile(
    val source: Path,
    val records: List<ResilienceEventRecord>,
    val truncated: Boolean,
    val droppedObservationCount: Long,
)

/**
 * Strict fail-closed JSONL parser for `kernelhound-resilience-events-{pid}.jsonl` files.
 *
 * Rejects malformed lines, missing required fields, `schemaVersion != 1`, `policyEligibility == true`,
 * and unknown event types with [ExitCode.ERR_INVALID_INPUT].
 */
internal object ResilienceEventLogParser {
    const val SUPPORTED_SCHEMA_VERSION: Int = 1
    private val jsonParser: Json = Json

    fun parseFile(path: Path): ParsedResilienceEventFile {
        if (!Files.isRegularFile(path)) {
            fail("Resilience event log is missing or not a regular file: $path")
        }
        val content = readUtf8(path)
        val records = mutableListOf<ResilienceEventRecord>()
        var truncated = false
        var droppedCount = 0L
        content.lineSequence().forEachIndexed { zeroIndex, rawLine ->
            val line = rawLine.trim()
            if (line.isNotEmpty()) {
                val record = parseLine(line, "$path:${zeroIndex + 1}")
                if (record is ResilienceEventRecord.SessionEnd) {
                    if (record.truncated) truncated = true
                    droppedCount += record.droppedObservationCount
                }
                records.add(record)
            }
        }
        return ParsedResilienceEventFile(path, records, truncated, droppedCount)
    }

    private fun readUtf8(path: Path): String =
        try {
            Files.readString(path, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "Failed to read resilience event log '$path': ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            )
        }

    private fun parseLine(
        line: String,
        location: String,
    ): ResilienceEventRecord {
        val obj = decodeObject(line, location)
        val schemaVersion = obj.reqInt("schemaVersion", location)
        if (schemaVersion != SUPPORTED_SCHEMA_VERSION) {
            fail("Unsupported schemaVersion=$schemaVersion at $location; expected $SUPPORTED_SCHEMA_VERSION")
        }
        val policyEligibility = obj.optBoolean("policyEligibility", location)
        if (policyEligibility == true) {
            fail("Resilience event log at $location must never set policyEligibility=true")
        }
        return when (val type = obj.reqString("type", location)) {
            "scope_open" -> parseScopeOpen(obj, location)
            "scope_close" -> parseScopeClose(obj, location)
            "observation" -> parseObservation(obj, location)
            "fault_delivered" -> parseFaultDelivered(obj, location)
            "violation" -> parseViolation(obj, location)
            "session_end" -> parseSessionEnd(obj, location)
            else -> fail("Unknown resilience event type '$type' at $location")
        }
    }

    private fun decodeObject(
        line: String,
        location: String,
    ): JsonObject =
        try {
            jsonParser.parseToJsonElement(line) as? JsonObject
                ?: fail("Expected JSON object at $location")
        } catch (ex: SerializationException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "Malformed JSON line at $location: ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            )
        } catch (ex: IllegalArgumentException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "Malformed JSON line at $location: ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            )
        }

    private fun parseScopeOpen(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.ScopeOpen =
        ResilienceEventRecord.ScopeOpen(
            scopeId = obj.reqLong("scopeId", location),
            scopeName = obj.reqString("scopeName", location),
            forbidFdLeaks = obj.reqBoolean("forbidFdLeaks", location),
            forbidThreadLeaks = obj.reqBoolean("forbidThreadLeaks", location),
            forbidNativeThreadLeaks = obj.reqBoolean("forbidNativeThreadLeaks", location),
        )

    private fun parseScopeClose(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.ScopeClose =
        ResilienceEventRecord.ScopeClose(
            scopeId = obj.reqLong("scopeId", location),
            scopeName = obj.reqString("scopeName", location),
        )

    private fun parseObservation(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.Observation =
        ResilienceEventRecord.Observation(
            scopeId = obj.reqLong("scopeId", location),
            syscall = obj.reqString("syscall", location),
            syscallNumber = obj.reqInt("syscallNumber", location),
            tid = obj.reqInt("tid", location),
            logicalThreadId = obj.reqLong("logicalThreadId", location),
            isVirtual = obj.reqBoolean("isVirtual", location),
            afterScopeClose = obj.reqBoolean("afterScopeClose", location),
            path = obj.optString("path", location),
            secondaryPath = obj.optString("secondaryPath", location),
            fdKind = obj.optString("fdKind", location),
            matchedFrame = obj.optString("matchedFrame", location),
            stackTrace = obj.optStackTrace(location),
        )

    private fun parseFaultDelivered(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.FaultDelivered =
        ResilienceEventRecord.FaultDelivered(
            scopeId = obj.reqLong("scopeId", location),
            syscall = obj.reqString("syscall", location),
            errno = obj.reqInt("errno", location),
            errnoName = obj.reqString("errnoName", location),
            tid = obj.reqInt("tid", location),
            threadName = obj.reqString("threadName", location),
            isVirtual = obj.reqBoolean("isVirtual", location),
            target = obj.optString("target", location),
            matchedFrame = obj.optString("matchedFrame", location),
            stackTrace = obj.optStackTrace(location),
        )

    private fun parseViolation(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.Violation =
        ResilienceEventRecord.Violation(
            scopeId = obj.reqLong("scopeId", location),
            rule = obj.reqString("rule", location),
            syscall = obj.reqString("syscall", location),
            syscallNumber = obj.reqInt("syscallNumber", location),
            tid = obj.reqInt("tid", location),
            afterScopeClose = obj.reqBoolean("afterScopeClose", location),
            detail = obj.reqString("detail", location),
        )

    private fun parseSessionEnd(
        obj: JsonObject,
        location: String,
    ): ResilienceEventRecord.SessionEnd =
        ResilienceEventRecord.SessionEnd(
            pid = obj.reqLong("pid", location),
            truncated = obj.reqBoolean("truncated", location),
            droppedObservationCount = obj.reqLong("droppedObservationCount", location),
        )

    private fun JsonObject.optStackTrace(location: String): List<RuntimeStackFrame> {
        val raw = this["stackTrace"] ?: return emptyList()
        if (raw is JsonNull) return emptyList()
        val arr = raw as? JsonArray ?: fail("Expected array for 'stackTrace' at $location")
        return arr.map { elem ->
            val frameObj = elem as? JsonObject ?: fail("Expected object element in 'stackTrace' at $location")
            RuntimeStackFrame(
                className = frameObj.reqString("className", location),
                methodName = frameObj.reqString("methodName", location),
                fileName = frameObj.optString("fileName", location),
                lineNumber = frameObj.optInt("lineNumber", location) ?: -1,
                bytecodeIndex = frameObj.optInt("bytecodeIndex", location) ?: -1,
                descriptor = frameObj.optString("descriptor", location),
            )
        }
    }

    private fun JsonObject.reqString(
        key: String,
        location: String,
    ): String {
        val prim = this[key] as? JsonPrimitive ?: fail("Missing string '$key' at $location")
        if (!prim.isString) fail("Expected string '$key' at $location")
        return prim.contentOrNull ?: fail("Missing string '$key' at $location")
    }

    private fun JsonObject.optString(
        key: String,
        location: String,
    ): String? {
        val raw = this[key] ?: return null
        if (raw is JsonNull) return null
        val prim = raw as? JsonPrimitive ?: fail("Expected string '$key' at $location")
        if (!prim.isString) fail("Expected string '$key' at $location")
        return prim.contentOrNull
    }

    private fun JsonObject.reqInt(
        key: String,
        location: String,
    ): Int {
        val prim = this[key] as? JsonPrimitive ?: fail("Missing integer '$key' at $location")
        if (prim.isString) fail("Expected integer '$key' at $location")
        return prim.intOrNull ?: fail("Expected integer '$key' at $location")
    }

    private fun JsonObject.optInt(
        key: String,
        location: String,
    ): Int? {
        val raw = this[key] ?: return null
        if (raw is JsonNull) return null
        val prim = raw as? JsonPrimitive ?: fail("Expected integer '$key' at $location")
        if (prim.isString) fail("Expected integer '$key' at $location")
        return prim.intOrNull ?: fail("Expected integer '$key' at $location")
    }

    private fun JsonObject.reqLong(
        key: String,
        location: String,
    ): Long {
        val prim = this[key] as? JsonPrimitive ?: fail("Missing long '$key' at $location")
        if (prim.isString) fail("Expected long '$key' at $location")
        return prim.longOrNull ?: fail("Expected long '$key' at $location")
    }

    private fun JsonObject.reqBoolean(
        key: String,
        location: String,
    ): Boolean {
        val prim = this[key] as? JsonPrimitive ?: fail("Missing boolean '$key' at $location")
        if (prim.isString) fail("Expected boolean '$key' at $location")
        return prim.booleanOrNull ?: fail("Expected boolean '$key' at $location")
    }

    private fun JsonObject.optBoolean(
        key: String,
        location: String,
    ): Boolean? {
        val raw = this[key] ?: return null
        if (raw is JsonNull) return null
        val prim = raw as? JsonPrimitive ?: fail("Expected boolean '$key' at $location")
        if (prim.isString) fail("Expected boolean '$key' at $location")
        return prim.booleanOrNull ?: fail("Expected boolean '$key' at $location")
    }

    private fun fail(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message)
}
