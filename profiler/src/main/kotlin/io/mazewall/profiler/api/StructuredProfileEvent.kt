@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.internal.hotspot.HotSpotEvent
import io.mazewall.profiler.internal.hotspot.optionalText
import io.mazewall.profiler.internal.hotspot.optionalUlong
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.jetbrains.annotations.ApiStatus
import java.util.Base64

/**
 * Raw handler-entry arguments are diagnostic, not resolved Landlock operands or successful operation results.
 *
 * Unsigned 64-bit fields ([processStartTicks], [captureBootNanos], [correlationId], [flags], [mode])
 * carry raw 64-bit bits in signed [Long]; use [java.lang.Long.compareUnsigned] /
 * [java.lang.Long.toUnsignedString] when interpreting them.
 */
@MazewallExperimental
@ApiStatus.Experimental
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
public class StructuredProfileEvent internal constructor(
    value: HotSpotEvent,
) {
    private val arguments = Json.parseToJsonElement(value.rawJson) as JsonObject
    private val bytes = arguments.optionalText("filename_bytes")?.let { Base64.getDecoder().decode(it) }
    public val pid: Pid = value.pid
    public val tid: Tid = value.tid
    public val processStartTicks: Long = value.processStartTicks.toLong()
    public val captureBootNanos: Long = value.captureBootNanos.toLong()
    public val correlationId: Long = value.correlationId.toLong()
    public val filename: String = value.filename
    public val filenameBytes: ByteArray? get() = bytes?.copyOf()
    public val pathTruncated: Boolean = value.pathTruncated
    public val dirfd: Int? = optionalInt("dirfd")
    public val flags: Long? = arguments.optionalUlong("flags")?.toLong()
    public val mode: Long? = arguments.optionalUlong("mode")?.toLong()
    public val argumentRead: Int? = optionalInt("argument_read")
    public val registerRead: Int? = optionalInt("register_read")
    public val rawJson: String = value.rawJson

    private fun optionalInt(key: String): Int? = (arguments[key] as? JsonPrimitive)?.content?.toIntOrNull()
}
