package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.UUID

/** Shared ASCII `key=value` record codec with strict LF framing and canonical scalar parsing. */
@MazewallInternal
public object AsciiRecordCodec {
    private const val LF: Byte = 10
    private const val PRINTABLE_MIN: Byte = 32
    private const val PRINTABLE_MAX: Byte = 126
    private val PRINTABLE_ASCII = PRINTABLE_MIN..PRINTABLE_MAX
    private const val NONE = "none"

    public fun encode(block: StringBuilder.() -> Unit): ByteArray = buildString(block).toByteArray(Charsets.US_ASCII)

    public fun appendField(
        builder: StringBuilder,
        key: String,
        value: Any?,
    ) {
        builder
            .append(key)
            .append('=')
            .append(value ?: NONE)
            .append('\n')
    }

    public fun requireAsciiText(
        bytes: ByteArray,
        label: String,
    ): String {
        require(bytes.all { it == LF || it in PRINTABLE_ASCII }) { "$label must be ASCII with LF" }
        return bytes.toString(Charsets.US_ASCII)
    }

    public fun decodeLines(
        bytes: ByteArray,
        label: String,
    ): List<String> {
        val text = requireAsciiText(bytes, label)
        require(text.endsWith('\n')) { "$label must end with LF" }
        return text.removeSuffix("\n").split('\n')
    }

    public fun decodeFieldValues(
        lines: List<String>,
        keys: List<String>,
        label: String,
    ): List<String> {
        require(lines.size == keys.size) { "invalid $label field count" }
        return lines.zip(keys) { line, key ->
            require(line.startsWith("$key=")) { "invalid $label field $key" }
            line.removePrefix("$key=")
        }
    }

    public fun decodeFieldMap(
        lines: List<String>,
        keys: List<String>,
        label: String,
    ): Map<String, String> {
        val values = decodeFieldValues(lines, keys, label)
        return keys.zip(values).toMap()
    }

    public fun decodeUnsignedLong(
        raw: String,
        label: String,
        allowZero: Boolean = false,
    ): Long {
        val value = requireNotNull(raw.toLongOrNull()) { "invalid $label" }
        require(value.toString() == raw && (value > 0 || (allowZero && value == 0L))) {
            "noncanonical $label"
        }
        return value
    }

    public fun decodeOptionalUnsignedLong(
        raw: String,
        label: String,
        allowZero: Boolean = false,
    ): Long? = raw.takeUnless { it == NONE }?.let { decodeUnsignedLong(it, label, allowZero) }

    public fun decodeCanonicalInt(
        raw: String,
        label: String,
        allowZero: Boolean = false,
    ): Int {
        val value = decodeUnsignedLong(raw, label, allowZero)
        require(value <= Int.MAX_VALUE) { "$label exceeds integer range" }
        return value.toInt()
    }

    public fun decodeOptionalCanonicalInt(
        raw: String,
        label: String,
        allowZero: Boolean = false,
    ): Int? = raw.takeUnless { it == NONE }?.let { decodeCanonicalInt(it, label, allowZero) }

    public fun decodePositivePid(
        raw: String,
        label: String,
    ): Long = decodeUnsignedLong(raw, label, allowZero = false)

    public fun decodeUuid(
        raw: String,
        label: String,
    ): UUID =
        try {
            UUID.fromString(raw)
        } catch (invalid: IllegalArgumentException) {
            throw IllegalArgumentException("invalid $label UUID", invalid)
        }
}
