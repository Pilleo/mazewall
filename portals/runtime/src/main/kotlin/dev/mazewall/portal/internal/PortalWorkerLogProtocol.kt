// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalWorkerLogEntry
import java.util.concurrent.TimeUnit

internal data class ParsedWorkerLog(
    val level: System.Logger.Level,
    val loggerName: String,
    val message: String,
)

internal sealed interface LogRateLimitDecision {
    data class Emit(
        val droppedSinceLast: Long,
    ) : LogRateLimitDecision

    data object Drop : LogRateLimitDecision
}

/**
 * Per-worker token-bucket rate limiter enforcing bounded line and byte throughput.
 * Excess entries are dropped and aggregated into [LogRateLimitDecision.Emit.droppedSinceLast].
 */
internal class WorkerLogRateLimiter(
    private val linesPerSecond: Int = DEFAULT_LINES_PER_SECOND,
    private val bytesPerSecond: Int = DEFAULT_BYTES_PER_SECOND,
    private val clockNanos: () -> Long = System::nanoTime,
) {
    private val lock = Any()
    private var lineTokens: Double = linesPerSecond.toDouble()
    private var byteTokens: Double = bytesPerSecond.toDouble()
    private var lastRefillNanos: Long = clockNanos()
    private var droppedSinceLast: Long = 0L

    init {
        require(linesPerSecond > 0) { "linesPerSecond must be positive" }
        require(bytesPerSecond > 0) { "bytesPerSecond must be positive" }
    }

    fun tryAcquire(byteCost: Int): LogRateLimitDecision =
        synchronized(lock) {
            refill()
            val cost = byteCost.coerceAtLeast(1).toDouble()
            if (lineTokens >= 1.0 && byteTokens >= cost) {
                lineTokens -= 1.0
                byteTokens -= cost
                val dropped = droppedSinceLast
                droppedSinceLast = 0L
                LogRateLimitDecision.Emit(dropped)
            } else {
                droppedSinceLast++
                LogRateLimitDecision.Drop
            }
        }

    fun droppedCount(): Long = synchronized(lock) { droppedSinceLast }

    private fun refill() {
        val now = clockNanos()
        val elapsedNanos = (now - lastRefillNanos).coerceAtLeast(0L)
        if (elapsedNanos == 0L) return
        lastRefillNanos = now
        val elapsedSeconds = elapsedNanos.toDouble() / NANOS_PER_SECOND
        lineTokens = minOf(linesPerSecond.toDouble(), lineTokens + elapsedSeconds * linesPerSecond)
        byteTokens = minOf(bytesPerSecond.toDouble(), byteTokens + elapsedSeconds * bytesPerSecond)
    }

    companion object {
        const val DEFAULT_LINES_PER_SECOND: Int = 64
        const val DEFAULT_BYTES_PER_SECOND: Int = 64 * 1024
        private val NANOS_PER_SECOND: Double = TimeUnit.SECONDS.toNanos(1L).toDouble()
    }
}

/**
 * Zero-reflection, zero-polymorphism parser and sanitizer for worker flat JSON log lines:
 * `{"lvl":"WARN","log":"...","msg":"..."}`.
 */
internal object PortalWorkerLogProtocol {
    private val ANSI_SEQUENCE =
        Regex("""\u001B\[[0-9;?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)""")
    private val ALLOWED_KEYS = setOf("lvl", "log", "msg")
    private const val MAX_LOGGER_LENGTH = 128
    private const val MAX_MESSAGE_LENGTH = 1024
    private const val UNICODE_HEX_DIGITS = 4
    private const val HEX_RADIX = 16
    private const val MIN_PRINTABLE_ASCII = 0x20

    fun stripAnsiAndControl(raw: String): String {
        val withoutAnsi = ANSI_SEQUENCE.replace(raw, "")
        val out = StringBuilder(withoutAnsi.length)
        for (ch in withoutAnsi) {
            out.append(if (ch.isISOControl()) '?' else ch)
        }
        return out.toString()
    }

    /**
     * Parses a closed flat JSON object with exactly the three string keys `lvl`, `log`, and `msg`.
     * Returns `null` on any malformed syntax, unknown key, unknown level, nested value, or trailing data.
     */
    fun parseFlatLogJson(line: String): ParsedWorkerLog? {
        val fields = readFlatObject(FlatJsonReader(line))
        val level = fields?.get("lvl")?.let(::parseLevel)
        val rawLog = fields?.get("log")
        val rawMsg = fields?.get("msg")
        return if (level != null && rawLog != null && rawMsg != null) {
            ParsedWorkerLog(
                level = level,
                loggerName = stripAnsiAndControl(rawLog).take(MAX_LOGGER_LENGTH),
                message = stripAnsiAndControl(rawMsg).take(MAX_MESSAGE_LENGTH),
            )
        } else {
            null
        }
    }

    private fun readFlatObject(reader: FlatJsonReader): Map<String, String>? {
        val fields = LinkedHashMap<String, String>(ALLOWED_KEYS.size)
        reader.skipWhitespace()
        var valid = reader.consume('{')
        var first = true
        while (valid) {
            reader.skipWhitespace()
            if (reader.consume('}')) break
            valid = (first || reader.consume(',')) && readEntryInto(reader, fields)
            first = false
        }
        reader.skipWhitespace()
        return if (valid && reader.isExhausted() && fields.keys == ALLOWED_KEYS) fields else null
    }

    private fun readEntryInto(
        reader: FlatJsonReader,
        fields: MutableMap<String, String>,
    ): Boolean {
        reader.skipWhitespace()
        val key = reader.readString() ?: return false
        reader.skipWhitespace()
        val hasColon = reader.consume(':')
        reader.skipWhitespace()
        val value = if (hasColon) reader.readString() else null
        val accepted = value != null && key in ALLOWED_KEYS && key !in fields
        if (accepted) {
            fields[key] = value
        }
        return accepted
    }

    fun toEntry(
        rawLine: String,
        group: String,
        workerPid: Long,
        generation: String,
        droppedSinceLast: Long,
    ): PortalWorkerLogEntry {
        val parsed = if (rawLine.startsWith("{")) parseFlatLogJson(rawLine) else null
        return if (parsed != null) {
            PortalWorkerLogEntry(
                group = group,
                workerPid = workerPid,
                generation = generation,
                level = parsed.level,
                loggerName = parsed.loggerName,
                message = parsed.message,
                droppedSinceLast = droppedSinceLast,
            )
        } else {
            PortalWorkerLogEntry(
                group = group,
                workerPid = workerPid,
                generation = generation,
                level = System.Logger.Level.INFO,
                loggerName = "worker.output",
                message = stripAnsiAndControl(rawLine).take(MAX_MESSAGE_LENGTH),
                droppedSinceLast = droppedSinceLast,
            )
        }
    }

    private fun parseLevel(raw: String): System.Logger.Level? =
        when (raw) {
            "TRACE" -> System.Logger.Level.TRACE
            "DEBUG" -> System.Logger.Level.DEBUG
            "INFO" -> System.Logger.Level.INFO
            "WARN", "WARNING" -> System.Logger.Level.WARNING
            "ERROR", "SEVERE" -> System.Logger.Level.ERROR
            else -> null
        }

    private class FlatJsonReader(
        private val input: String,
    ) {
        private var pos = 0

        fun isExhausted(): Boolean = pos >= input.length

        fun skipWhitespace() {
            while (pos < input.length && (input[pos] == ' ' || input[pos] == '\t')) {
                pos++
            }
        }

        fun consume(expected: Char): Boolean {
            if (pos >= input.length || input[pos] != expected) return false
            pos++
            return true
        }

        fun readString(): String? {
            if (!consume('"')) return null
            val out = StringBuilder()
            var result: String? = null
            var failed = false
            while (pos < input.length && result == null && !failed) {
                val ch = input[pos++]
                if (ch == '"') {
                    result = out.toString()
                } else {
                    val decoded =
                        when {
                            ch == '\\' -> readEscape()
                            ch.code < MIN_PRINTABLE_ASCII -> null
                            else -> ch
                        }
                    if (decoded == null) failed = true else out.append(decoded)
                }
            }
            return result
        }

        private fun readEscape(): Char? {
            if (pos >= input.length) return null
            val escaped = input[pos++]
            return when (escaped) {
                '"', '\\', '/' -> escaped
                'b' -> '\b'
                'f' -> '\u000C'
                'n' -> '\n'
                'r' -> '\r'
                't' -> '\t'
                'u' -> readUnicodeEscape()
                else -> null
            }
        }

        private fun readUnicodeEscape(): Char? {
            if (pos + UNICODE_HEX_DIGITS > input.length) return null
            val code = input.substring(pos, pos + UNICODE_HEX_DIGITS).toIntOrNull(HEX_RADIX) ?: return null
            pos += UNICODE_HEX_DIGITS
            return code.toChar()
        }
    }
}
