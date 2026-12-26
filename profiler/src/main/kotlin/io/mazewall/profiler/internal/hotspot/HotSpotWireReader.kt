@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharsetDecoder
import java.nio.charset.CodingErrorAction
import java.util.Locale

private const val MAX_SESSION_ID_LENGTH = 128
private const val MAX_EVENT_ID_LENGTH = 256
private const val MAX_JSON_DEPTH = 64
private const val OBSERVED_SCHEMA = 3uL

internal enum class HotSpotRecordKind(
    val wireName: String,
) {
    COLLECTOR_ATTACHED("collector_attached"),
    SESSION_STARTED("session_started"),
    COLLECTOR_READY("collector_ready"),
    COLLECTOR_ERROR("collector_error"),
    EVENT("event"),
    ENRICHMENT("enrichment"),
    RECOVERY("recovery"),
    SESSION_SUMMARY("session_summary"),
    ;

    companion object {
        private val byWireName: Map<String, HotSpotRecordKind> = entries.associateBy(HotSpotRecordKind::wireName)

        fun parse(wireName: String): HotSpotRecordKind = byWireName[wireName] ?: throw HotSpotProtocolException("unsupported collector record kind $wireName")
    }
}

internal data class HotSpotWireRecord(
    val kind: HotSpotRecordKind,
    val sessionId: String,
    val eventId: String?,
    val objectValue: JsonObject,
    val rawJson: String,
    val byteSize: Int,
)

internal data class HotSpotWireReceipt(
    val records: ULong,
    val bytes: ULong,
    val sha256: String,
    val validEof: Boolean,
)

internal class HotSpotWireReader(
    private val limits: HotSpotReplayLimits,
    private val expectedSchemaVersion: ULong = 1uL,
) {
    init {
        require(expectedSchemaVersion in 1uL..OBSERVED_SCHEMA)
    }

    fun read(
        input: InputStream,
        consume: (HotSpotWireRecord) -> Unit,
    ): HotSpotWireReceipt {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        var prefixRecords = 0uL
        var prefixBytes = 0uL
        var summarySeen = false
        val line = ByteArrayOutputStream()
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        val decoder = Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        var records = 0
        while (true) {
            val count = input.read(buffer)
            if (count == -1) {
                checkHotSpotProtocol(line.size() == 0, "truncated JSONL record without newline")
                val shaHex = digest.digest().joinToString("") { "%02x".format(Locale.ROOT, it) }
                return HotSpotWireReceipt(prefixRecords, prefixBytes, shaHex, validEof = summarySeen)
            }
            var start = 0
            for (index in 0 until count) {
                if (buffer[index] == '\n'.code.toByte()) {
                    append(line, buffer, start, index - start)
                    checkHotSpotProtocol(line.size() != 0, "empty JSONL record")
                    checkHotSpotProtocol(++records <= limits.maxWireRecords, "wire record limit exceeded")
                    checkHotSpotProtocol(!summarySeen, "appended record after final summary")
                    val rawLineBytes = line.toByteArray()
                    val decoded = decode(rawLineBytes, decoder)
                    if (decoded.kind == HotSpotRecordKind.SESSION_SUMMARY) {
                        summarySeen = true
                    } else {
                        prefixRecords++
                        prefixBytes += rawLineBytes.size.toULong() + 1uL
                        digest.update(rawLineBytes)
                        digest.update('\n'.code.toByte())
                    }
                    consume(decoded)
                    line.reset()
                    start = index + 1
                }
            }
            append(line, buffer, start, count - start)
        }
    }

    private fun append(
        line: ByteArrayOutputStream,
        buffer: ByteArray,
        start: Int,
        count: Int,
    ) {
        checkHotSpotProtocol(count <= limits.maxLineBytes - line.size(), "wire line byte limit exceeded")
        line.write(buffer, start, count)
    }

    private fun decode(
        bytes: ByteArray,
        decoder: CharsetDecoder,
    ): HotSpotWireRecord {
        val text = try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (failure: java.nio.charset.CharacterCodingException) {
            throw HotSpotProtocolException("invalid UTF-8 record", failure)
        }
        val row = parseObject(text)
        checkHotSpotProtocol(row.ulong("schema_version") == expectedSchemaVersion, "unsupported collector schema")
        when (expectedSchemaVersion) {
            OBSERVED_SCHEMA -> checkHotSpotProtocol(!row.boolean("policy_eligibility"), "observations cannot be policy eligible")
            2uL -> checkHotSpotProtocol(!row.containsKey("policy_eligibility"), "schema2 cannot carry observation policy fields")
        }
        val session = row.text("session_id")
        checkHotSpotProtocol(session.length in 1..MAX_SESSION_ID_LENGTH, "invalid session identity length")
        val eventId = row.optionalText("event_id")
        checkHotSpotProtocol(eventId == null || (eventId.length <= MAX_EVENT_ID_LENGTH && eventId.startsWith("$session:")), "occurrence/session mismatch")
        val kind = HotSpotRecordKind.parse(row.text("kind"))
        if (expectedSchemaVersion != 1uL) {
            val payload = when (kind) {
                HotSpotRecordKind.SESSION_STARTED,
                HotSpotRecordKind.COLLECTOR_READY,
                HotSpotRecordKind.COLLECTOR_ERROR,
                -> row["lifecycle"] as? JsonObject
                HotSpotRecordKind.ENRICHMENT -> row["evidence"] as? JsonObject
                HotSpotRecordKind.COLLECTOR_ATTACHED,
                HotSpotRecordKind.EVENT,
                HotSpotRecordKind.RECOVERY,
                HotSpotRecordKind.SESSION_SUMMARY,
                -> null
            }
            val provider = payload?.get("provider") as? JsonObject
            val canonical = listOf("name", "gadget_revision", "profiler_revision", "patch_sha256")
            checkHotSpotProtocol(
                provider == null || provider.keys.all { key -> canonical.all { it == key || !it.equals(key, ignoreCase = true) } },
                "noncanonical provider key",
            )
        }
        return HotSpotWireRecord(kind, session, eventId, row, text, bytes.size)
    }

    private fun parseObject(text: String): JsonObject {
        try {
            checkObjectKeys(text)
            return Json.parseToJsonElement(text).requireJsonObject("record is not an object")
        } catch (failure: HotSpotProtocolException) {
            throw failure
        } catch (failure: IllegalArgumentException) {
            throw HotSpotProtocolException("invalid JSON record", failure)
        }
    }

    // Check members before the JSON tree parser replaces earlier values. Syntax remains
    // the tree parser's responsibility. Array frames carry no member names.
    private fun checkObjectKeys(text: String) {
        checkJsonDepth(text, MAX_JSON_DEPTH) { throw HotSpotProtocolException("JSON nesting limit exceeded") }
        val frames = ArrayDeque<MutableSet<String>?>()
        var stringStart = -1
        var escaped = false
        for ((index, character) in text.withIndex()) {
            when {
                escaped -> escaped = false
                stringStart >= 0 && character == '\\' -> escaped = true
                stringStart >= 0 && character == '"' -> {
                    text.recordObjectKey(stringStart, index, frames.lastOrNull())
                    stringStart = -1
                }
                stringStart >= 0 -> Unit
                character == '"' -> stringStart = index
                character == '{' || character == '[' -> frames.addLast(if (character == '{') HashSet() else null)
                character == '}' || character == ']' -> frames.removeLastOrNull()
            }
        }
    }

    private fun String.recordObjectKey(
        openingQuote: Int,
        closingQuote: Int,
        keys: MutableSet<String>?,
    ) {
        if (keys == null || !memberColonFollows(closingQuote + 1)) return
        val unquoted = substring(openingQuote + 1, closingQuote)
        val key = if ('\\' in unquoted) Json.decodeFromString<String>(substring(openingQuote, closingQuote + 1)) else unquoted
        checkHotSpotProtocol(keys.add(key), "duplicate JSON object key")
    }

    private fun String.memberColonFollows(afterQuote: Int): Boolean {
        var index = afterQuote
        while (index < length && this[index] in " \t\r\n") index++
        return index < length && this[index] == ':'
    }
}

internal fun checkJsonDepth(
    text: String,
    maxDepth: Int,
    onExceeded: () -> Nothing,
) {
    var depth = 0
    var quoted = false
    var escaped = false
    for (character in text) {
        when {
            escaped -> escaped = false
            quoted && character == '\\' -> escaped = true
            character == '"' -> quoted = !quoted
            !quoted && (character == '{' || character == '[') -> {
                depth++
                if (depth > maxDepth) onExceeded()
            }
            !quoted && (character == '}' || character == ']') -> depth--
        }
    }
}

internal fun JsonElement.requireJsonObject(message: String): JsonObject = this as? JsonObject ?: throw HotSpotProtocolException(message)

internal fun JsonObject.objectField(key: String): JsonObject = this[key]?.requireJsonObject("missing object $key") ?: throw HotSpotProtocolException("missing object $key")

internal fun JsonObject.text(key: String): String = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: throw HotSpotProtocolException("missing string $key")

internal fun JsonObject.optionalText(key: String): String? = if (containsKey(key)) text(key) else null

internal fun JsonObject.ulong(key: String): ULong {
    val primitive = this[key] as? JsonPrimitive ?: throw HotSpotProtocolException("missing or non-primitive $key")
    checkHotSpotProtocol(!primitive.isString && primitive.content.isNotEmpty() && primitive.content.all { it in '0'..'9' }, "invalid uint64 $key")
    return primitive.content.toULongOrNull() ?: throw HotSpotProtocolException("invalid uint64 overflow $key")
}

internal fun JsonObject.optionalUlong(key: String): ULong? = if (containsKey(key)) ulong(key) else null

internal fun JsonObject.uint(key: String): UInt = ulong(key).takeIf { it <= UInt.MAX_VALUE.toULong() }?.toUInt() ?: throw HotSpotProtocolException("invalid uint32 $key")

internal fun JsonObject.optionalUint(key: String): UInt? = if (containsKey(key)) uint(key) else null

internal fun JsonObject.boolean(key: String): Boolean = (this[key] as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull ?: throw HotSpotProtocolException("invalid Boolean $key")

internal fun JsonObject.array(key: String): JsonArray = this[key] as? JsonArray ?: throw HotSpotProtocolException("missing array $key")
