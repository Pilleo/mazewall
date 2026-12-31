@file:JvmName("PortalRichCodec")

package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.math.BigInteger
import java.net.URI
import java.time.Duration
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.time.OffsetDateTime
import java.time.Period
import java.time.ZonedDateTime
import java.time.format.DateTimeParseException

private const val INT_BYTES: Int = 4
private const val LONG_BYTES: Int = 8

@MazewallInternal
public fun PortalCodec.Reader.localDate(): LocalDate = parseTemporal("LocalDate", LocalDate::parse)

@MazewallInternal
public fun PortalCodec.Reader.localTime(): LocalTime = parseTemporal("LocalTime", LocalTime::parse)

@MazewallInternal
public fun PortalCodec.Reader.localDateTime(): LocalDateTime = parseTemporal("LocalDateTime", LocalDateTime::parse)

@MazewallInternal
public fun PortalCodec.Reader.offsetDateTime(): OffsetDateTime = parseTemporal("OffsetDateTime", OffsetDateTime::parse)

@MazewallInternal
public fun PortalCodec.Reader.zonedDateTime(): ZonedDateTime = parseTemporal("ZonedDateTime", ZonedDateTime::parse)

@MazewallInternal
public fun PortalCodec.Reader.duration(): Duration = parseTemporal("Duration", Duration::parse)

@MazewallInternal
public fun PortalCodec.Reader.period(): Period = parseTemporal("Period", Period::parse)

@MazewallInternal
public fun PortalCodec.Reader.uri(): URI =
    try {
        URI.create(string())
    } catch (invalid: IllegalArgumentException) {
        throw malformed("malformed URI value", invalid)
    }

@MazewallInternal
public fun PortalCodec.Reader.bigInteger(): BigInteger {
    val raw = readBytes(PortalCodec.MAX_BIG_INTEGER_BYTES, PortalCodec.PayloadShape.BIG_INTEGER)
    if (raw.isEmpty()) throw malformed("empty BigInteger encoding")
    if (raw.size > 1 && ((raw[0] == 0.toByte() && raw[1] >= 0) || (raw[0] == (-1).toByte() && raw[1] < 0))) {
        throw malformed("noncanonical BigInteger sign padding")
    }
    return BigInteger(raw)
}

@MazewallInternal
public fun PortalCodec.Reader.intArray(): IntArray {
    val (count, start) = readPrimitiveArrayRange(INT_BYTES)
    val bytes = backingBytes()
    return IntArray(count) { i -> PortalCodec.readIntAt(bytes, start + i * INT_BYTES) }
}

@MazewallInternal
public fun PortalCodec.Reader.longArray(): LongArray {
    val (count, start) = readPrimitiveArrayRange(LONG_BYTES)
    val bytes = backingBytes()
    return LongArray(count) { i -> PortalCodec.readLongAt(bytes, start + i * LONG_BYTES) }
}

@MazewallInternal
public fun PortalCodec.Reader.floatArray(): FloatArray {
    val (count, start) = readPrimitiveArrayRange(INT_BYTES)
    val bytes = backingBytes()
    return FloatArray(count) { i -> Float.fromBits(PortalCodec.readIntAt(bytes, start + i * INT_BYTES)) }
}

@MazewallInternal
public fun PortalCodec.Reader.doubleArray(): DoubleArray {
    val (count, start) = readPrimitiveArrayRange(LONG_BYTES)
    val bytes = backingBytes()
    return DoubleArray(count) { i -> Double.fromBits(PortalCodec.readLongAt(bytes, start + i * LONG_BYTES)) }
}

private inline fun <T> PortalCodec.Reader.parseTemporal(
    label: String,
    parse: (String) -> T,
): T =
    try {
        parse(string())
    } catch (invalid: DateTimeParseException) {
        throw malformed("malformed $label value", invalid)
    }
