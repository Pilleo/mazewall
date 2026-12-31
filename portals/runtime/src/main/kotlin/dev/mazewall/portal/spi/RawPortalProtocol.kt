package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalRequestWriter
import java.nio.file.Path

internal data class RawPortalLaunchSpec(
    val handlerClassName: String,
    val handlerClasspath: List<Path>,
)

/** Host-side and worker-side codec and validation rules for codegen-free `RawPortal`. */
@MazewallInternal
public object RawPortalProtocol {
    public const val RAW_HANDLER_ARG: String = "--raw-handler"
    public const val RAW_CLASSPATH_ARG: String = "--raw-classpath"
    public val RAW_SERVICE_ID: PortalServiceId = PortalServiceId("raw-portal")
    public const val MAX_TOOL_ID_LENGTH: Int = 256
    public const val MAX_HANDLER_CLASS_NAME_LENGTH: Int = 512

    private const val WIRE_FIELD_OVERHEAD_BYTES = 8L
    private val TOOL_ID_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
    private val HANDLER_CLASS_NAME_REGEX =
        Regex("^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*(\\$[A-Za-z0-9_]+)*$")
    private val FORBIDDEN_HANDLER_PREFIXES =
        listOf(
            "java.",
            "javax.",
            "jdk.",
            "sun.",
            "kotlin.",
            "dev.mazewall.enforcer.",
            "dev.mazewall.platform.",
            "dev.mazewall.ffi.",
            "dev.mazewall.portal.",
        )

    @MazewallInternal
    public class RawRequest(
        public val toolId: String,
        public val payload: ByteArray,
    )

    public fun validateToolId(toolId: String) {
        require(isValidToolId(toolId)) {
            "raw portal toolId must match ${TOOL_ID_REGEX.pattern}"
        }
    }

    public fun isValidToolId(toolId: String): Boolean = TOOL_ID_REGEX.matches(toolId)

    public fun validateHandlerClassName(className: String) {
        require(className.isNotBlank()) { "raw portal handler class name must not be blank" }
        require(className.length <= MAX_HANDLER_CLASS_NAME_LENGTH) {
            "raw portal handler class name exceeds $MAX_HANDLER_CLASS_NAME_LENGTH characters"
        }
        require(HANDLER_CLASS_NAME_REGEX.matches(className)) {
            "invalid raw portal handler class name: $className"
        }
        require(FORBIDDEN_HANDLER_PREFIXES.none { className.startsWith(it) }) {
            "raw portal handler class name uses a reserved package: $className"
        }
    }

    public fun exactRequestWireBytes(
        toolId: String,
        payload: ByteArray,
        maxBytes: Int,
    ): Int {
        validateToolId(toolId)
        val exactWireBytes = WIRE_FIELD_OVERHEAD_BYTES + toolId.length.toLong() + payload.size.toLong()
        if (exactWireBytes > maxBytes.toLong()) {
            throw PortalCallException(
                "raw portal request requires $exactWireBytes bytes, exceeding limit of $maxBytes bytes",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        return exactWireBytes.toInt()
    }

    public fun encodeRequest(
        toolId: String,
        payload: ByteArray,
        maxBytes: Int,
    ): ByteArray {
        val _ = exactRequestWireBytes(toolId, payload, maxBytes)
        return PortalRequestWriter(maxBytes)
            .apply {
                string(toolId)
                bytes(payload)
            }.toByteArray()
    }

    public fun decodeRequest(bytes: ByteArray): RawRequest {
        val reader = PortalCodec.Reader(bytes, "raw-portal")
        val toolId = reader.string()
        if (!isValidToolId(toolId)) {
            throw PortalMalformedPayloadException("invalid raw portal toolId", "raw-portal")
        }
        val payload = reader.bytes()
        reader.requireExhausted()
        return RawRequest(toolId, payload)
    }

    public fun rawManifestAttestationRecord(handlerClassName: String): String = "raw-handler-v1\nclass=$handlerClassName\n"
}
