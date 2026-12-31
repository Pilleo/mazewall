// @ref: docs/architecture/portals.md
package dev.mazewall.portal.worker

import java.io.PrintStream
import java.text.MessageFormat
import java.util.ResourceBundle
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord

/**
 * Zero-dependency worker-side logging bridge emitting closed flat JSON lines:
 * `{"lvl":"WARN","log":"...","msg":"..."}`.
 *
 * Host parsing in `PortalWorkerLogProtocol` uses zero reflection and broker-stamps
 * `(group, workerPid, generation)` so workers cannot spoof host metadata.
 */
public object PortalWorkerLogBridge {
    private const val MAX_LOGGER_CHARS = 128
    private const val MAX_MESSAGE_CHARS = 768
    private const val JSON_OVERHEAD_CHARS = 32
    private const val MIN_PRINTABLE_ASCII = 0x20
    private const val HEX_RADIX = 16
    private const val UNICODE_HEX_DIGITS = 4

    /** Formats a single closed flat JSON log line bounded to fit within `PortalWorkerOutput.MAX_LINE`. */
    public fun formatJsonLine(
        level: String,
        loggerName: String,
        message: String,
    ): String {
        val safeLevel = normalizeLevel(level)
        val safeLogger = loggerName.take(MAX_LOGGER_CHARS)
        val safeMessage = message.take(MAX_MESSAGE_CHARS)
        return buildString(safeLogger.length + safeMessage.length + JSON_OVERHEAD_CHARS) {
            append("{\"lvl\":\"")
            append(safeLevel)
            append("\",\"log\":\"")
            appendJsonEscaped(safeLogger)
            append("\",\"msg\":\"")
            appendJsonEscaped(safeMessage)
            append("\"}")
        }
    }

    /** Creates a zero-dependency `java.util.logging.Handler` writing flat JSON lines to [out]. */
    @JvmStatic
    @JvmOverloads
    public fun julHandler(out: PrintStream = System.err): Handler =
        object : Handler() {
            override fun publish(record: LogRecord) {
                if (!isLoggable(record)) return
                val level = mapJulLevel(record.level)
                val loggerName = record.loggerName ?: "worker"
                val rawMessage = record.message ?: ""
                val formatted =
                    if (record.parameters.isNullOrEmpty()) {
                        rawMessage
                    } else {
                        try {
                            MessageFormat(rawMessage).format(record.parameters)
                        } catch (_: IllegalArgumentException) {
                            rawMessage
                        }
                    }
                out.println(formatJsonLine(level, loggerName, formatted))
            }

            override fun flush() {
                out.flush()
            }

            override fun close() {
                flush()
            }
        }

    /** Zero-dependency `System.LoggerFinder` emitting closed flat JSON lines to [out]. */
    public class JsonSystemLoggerFinder(
        private val out: PrintStream = System.err,
    ) : System.LoggerFinder() {
        override fun getLogger(
            name: String,
            module: Module,
        ): System.Logger = JsonSystemLogger(name, out)
    }

    private class JsonSystemLogger(
        private val loggerName: String,
        private val out: PrintStream,
    ) : System.Logger {
        override fun getName(): String = loggerName

        override fun isLoggable(level: System.Logger.Level): Boolean = level != System.Logger.Level.OFF

        override fun log(
            level: System.Logger.Level,
            msg: String?,
        ) {
            if (!isLoggable(level)) return
            out.println(formatJsonLine(mapSystemLevel(level), loggerName, msg.orEmpty()))
        }

        override fun log(
            level: System.Logger.Level,
            bundle: ResourceBundle?,
            msg: String?,
            thrown: Throwable?,
        ) {
            if (!isLoggable(level)) return
            val base = msg ?: thrown?.message ?: thrown?.javaClass?.simpleName.orEmpty()
            val full = if (thrown != null && msg != null) "$base: ${thrown.javaClass.simpleName}: ${thrown.message.orEmpty()}" else base
            out.println(formatJsonLine(mapSystemLevel(level), loggerName, full))
        }

        override fun log(
            level: System.Logger.Level,
            bundle: ResourceBundle?,
            format: String?,
            vararg params: Any?,
        ) {
            if (!isLoggable(level)) return
            val raw = format.orEmpty()
            val formatted =
                if (params.isEmpty()) {
                    raw
                } else {
                    try {
                        MessageFormat.format(raw, *params)
                    } catch (_: IllegalArgumentException) {
                        raw
                    }
                }
            out.println(formatJsonLine(mapSystemLevel(level), loggerName, formatted))
        }
    }

    private fun normalizeLevel(raw: String): String =
        when (raw.uppercase(java.util.Locale.ROOT)) {
            "TRACE", "FINEST", "FINER" -> "TRACE"
            "DEBUG", "FINE" -> "DEBUG"
            "INFO", "CONFIG" -> "INFO"
            "WARN", "WARNING" -> "WARN"
            "ERROR", "SEVERE" -> "ERROR"
            else -> "INFO"
        }

    private fun mapJulLevel(level: Level): String =
        when {
            level.intValue() >= Level.SEVERE.intValue() -> "ERROR"
            level.intValue() >= Level.WARNING.intValue() -> "WARN"
            level.intValue() >= Level.INFO.intValue() -> "INFO"
            level.intValue() >= Level.FINE.intValue() -> "DEBUG"
            else -> "TRACE"
        }

    private fun mapSystemLevel(level: System.Logger.Level): String =
        when (level) {
            System.Logger.Level.TRACE -> "TRACE"
            System.Logger.Level.DEBUG -> "DEBUG"
            System.Logger.Level.INFO -> "INFO"
            System.Logger.Level.WARNING -> "WARN"
            System.Logger.Level.ERROR -> "ERROR"
            System.Logger.Level.ALL -> "TRACE"
            System.Logger.Level.OFF -> "INFO"
        }

    private fun StringBuilder.appendJsonEscaped(value: String) {
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                else -> {
                    if (ch.code < MIN_PRINTABLE_ASCII) {
                        append("\\u")
                        append(ch.code.toString(HEX_RADIX).padStart(UNICODE_HEX_DIGITS, '0'))
                    } else {
                        append(ch)
                    }
                }
            }
        }
    }
}
