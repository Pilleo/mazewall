@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Shared schema descriptor computes deterministic method IDs and exception lists from java.lang.reflect.Method.

package dev.mazewall.portal.spi.schema

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGeneratedNames
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalRequestWriter
import java.lang.reflect.Method
import java.security.MessageDigest
import java.util.HexFormat

@MazewallInternal
public data class PortalWireHandleDescriptor(
    public val handleClassName: String,
    public val handleTypeId: Int,
    public val methods: List<PortalWireMethodDescriptor>,
)

@MazewallInternal
public data class PortalWireServiceDescriptor(
    public val service: Class<*>,
    public val methods: List<PortalWireMethodDescriptor>,
    public val adapterIds: List<String> = emptyList(),
    public val handles: List<PortalWireHandleDescriptor> = emptyList(),
)

@MazewallInternal
public data class PortalWireMethodDescriptor(
    public val id: Int,
    public val name: String,
    public val parameters: List<PortalWireParameterDescriptor>,
    public val reply: PortalWireReplyDescriptor,
    public val exceptionTypeNames: List<String>,
)

@MazewallInternal
public data class PortalWireParameterDescriptor(
    public val sourceName: String,
    public val kind: Kind.Parameter,
    public val nullable: Boolean,
    public val grantRoot: String? = null,
)

@MazewallInternal
public data class PortalWireReplyDescriptor(
    public val kind: Kind.Result,
    public val nullable: Boolean,
)

@MazewallInternal
public object PortalWireSchema {
    // Schema version governs this representation. Codec version governs wire encoding rules.
    private const val SCHEMA_VERSION = "portal-schema-1"
    private const val CODEC_VERSION = "portal-codec-3"
    private const val GENERATED_ID_MODULUS = 1_000_000_000
    private const val GENERATED_ID_OFFSET = 1_000
    private val FINGERPRINT_REGEX: Regex = Regex("^sha256:[0-9a-f]{64}$")

    @JvmStatic
    public fun isValidFingerprint(value: String): Boolean = FINGERPRINT_REGEX.matches(value)

    @JvmStatic
    public fun methodId(
        serviceBinaryName: String,
        methodName: String,
        parameterBinaryNames: List<String>,
    ): Int {
        val key = "$serviceBinaryName#$methodName#${parameterBinaryNames.joinToString(",")}"
        return (key.hashCode() and Int.MAX_VALUE) % GENERATED_ID_MODULUS + GENERATED_ID_OFFSET
    }

    public fun methodId(
        service: Class<*>,
        method: Method,
    ): Int = methodId(service.name, method.name, method.parameterTypes.map { it.name })

    @JvmStatic
    public fun handleMethodId(
        rootServiceBinaryName: String,
        handleBinaryName: String,
        methodName: String,
        parameterBinaryNames: List<String>,
    ): Int {
        val key = "$rootServiceBinaryName->$handleBinaryName#$methodName#${parameterBinaryNames.joinToString(",")}"
        return (key.hashCode() and Int.MAX_VALUE) % GENERATED_ID_MODULUS + GENERATED_ID_OFFSET
    }

    public fun handleMethodId(
        rootService: Class<*>,
        handleClass: Class<*>,
        method: Method,
    ): Int = handleMethodId(rootService.name, handleClass.name, method.name, method.parameterTypes.map { it.name })

    @JvmStatic
    public fun handleTypeId(
        rootServiceBinaryName: String,
        handleBinaryName: String,
    ): Int {
        val key = "$rootServiceBinaryName->$handleBinaryName"
        return (key.hashCode() and Int.MAX_VALUE) % GENERATED_ID_MODULUS + GENERATED_ID_OFFSET
    }

    public fun handleTypeId(
        rootService: Class<*>,
        handleClass: Class<*>,
    ): Int = handleTypeId(rootService.name, handleClass.name)

    public fun describe(
        schema: PortalWireServiceDescriptor,
        workerEnabled: Boolean,
    ): String =
        buildString {
            val service = schema.service
            appendLine(
                "portal contract=${service.name} schema=$SCHEMA_VERSION codec=$CODEC_VERSION fingerprint=${fingerprint(schema)}",
            )
            appendLine("  hostStub=${PortalGeneratedNames.stubBinaryName(service)}")
            if (workerEnabled) appendLine("  workerDispatcher=${PortalGeneratedNames.dispatcherBinaryName(service)}")
            appendLine(
                "  maxFramePayloadBytes=${PortalFrame.MAX_PAYLOAD} maxFrameFds=${PortalFrame.MAX_FDS} " +
                    "maxCollectionElements=${PortalCodec.MAX_COLLECTION_ELEMENTS} " +
                    "defaultMaxTotalElements=${PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS}",
            )
            schema.methods.forEach { method ->
                val capabilityCount = method.parameters.count { it.kind is Kind.ReadFd }
                appendLine("  method=${method.name} id=${method.id}")
                appendLine("    request receiver=worker kind=Request capabilitySlots=$capabilityCount")
                method.parameters.forEach { parameter ->
                    describeShape("parameter.${parameter.sourceName}", parameter.kind, parameter.nullable)
                }
                appendLine("    reply receiver=host kind=Response capabilitySlots=0")
                describeShape("return", method.reply.kind, method.reply.nullable)
            }
            schema.handles.forEach { handle ->
                appendLine("  handle=${handle.handleClassName} typeId=${handle.handleTypeId}")
                handle.methods.forEach { method ->
                    val capabilityCount = method.parameters.count { it.kind is Kind.ReadFd }
                    appendLine("    method=${method.name} id=${method.id} capabilitySlots=$capabilityCount")
                    method.parameters.forEach { parameter ->
                        describeShape("  parameter.${parameter.sourceName}", parameter.kind, parameter.nullable)
                    }
                    describeShape("  return", method.reply.kind, method.reply.nullable)
                }
            }
        }

    private fun StringBuilder.describeShape(
        path: String,
        kind: Kind,
        nullable: Boolean = false,
    ) {
        val field = "    $path shape=${kind::class.java.simpleName} nullable=$nullable"
        when (kind) {
            is Kind.EnumT -> appendLine("$field enum=${kind.typeName.canonicalName}")
            is Kind.InputSnapshot -> appendLine("$field maxBytes=${kind.maximumBytes}")
            is Kind.EmptyObjectT -> appendLine("$field object=${kind.typeName.canonicalName}")
            is Kind.AdaptedT -> {
                appendLine("$field adapter=${kind.adapterId} external=${kind.externalTypeName.canonicalName}")
                describeShape("$path<wire>", kind.wireKind)
            }
            is Kind.RecordT -> describeRecordShape(path, field, kind)
            is Kind.SealedT -> describeSealedShape(path, field, kind)
            is Kind.NullableT -> {
                appendLine(field)
                describeShape("$path?", kind.element, nullable = true)
            }
            is Kind.OptionalT -> {
                appendLine(field)
                describeShape("$path<optional>", kind.element)
            }
            is Kind.ListT -> {
                appendLine(field)
                describeShape("$path[]", kind.element)
            }
            is Kind.SetT -> {
                appendLine(field)
                describeShape("$path{}", kind.element)
            }
            is Kind.MapT -> {
                appendLine(field)
                describeShape("$path{key}", kind.key)
                describeShape("$path{value}", kind.value)
            }
            is Kind.CallbackT -> describeCallbackShape(path, field, kind)
            is Kind.HandleT -> appendLine("$field handle=${kind.typeName.canonicalName}")
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            Kind.ReadFd, Kind.Blob, Kind.UnitT,
            -> appendLine(field)
        }
    }

    private fun StringBuilder.describeRecordShape(
        path: String,
        field: String,
        kind: Kind.RecordT,
    ) {
        appendLine("$field record=${kind.typeName.canonicalName}")
        kind.components.forEach { component -> describeShape("$path.${component.name}", component.kind) }
    }

    private fun StringBuilder.describeSealedShape(
        path: String,
        field: String,
        kind: Kind.SealedT,
    ) {
        appendLine("$field sealed=${kind.typeName.canonicalName}")
        kind.subtypes.forEach { subtype -> describeShape("$path[${subtype.tag}]", subtype.kind) }
    }

    private fun StringBuilder.describeCallbackShape(
        path: String,
        field: String,
        kind: Kind.CallbackT,
    ) {
        appendLine("$field callback=${kind.typeName.canonicalName} methods=${kind.methods.size}")
        kind.methods.forEach { method ->
            appendLine("      $path#${method.index}:${method.name} sig=${method.jvmSignature}")
            method.parameters.forEach { param ->
                describeShape("  $path#${method.index}.${param.name}", param.kind, param.nullable)
            }
            describeShape("  $path#${method.index}.return", method.replyKind, method.replyNullable)
        }
    }

    public fun fingerprint(schema: PortalWireServiceDescriptor): String = fingerprint(schema.service.name, schema.methods, schema.adapterIds, schema.handles)

    @JvmStatic
    @JvmOverloads
    public fun fingerprint(
        serviceBinaryName: String,
        methods: List<PortalWireMethodDescriptor>,
        adapterIds: List<String> = emptyList(),
    ): String = fingerprint(serviceBinaryName, methods, adapterIds, emptyList())

    @JvmStatic
    public fun fingerprint(
        serviceBinaryName: String,
        methods: List<PortalWireMethodDescriptor>,
        adapterIds: List<String>,
        handles: List<PortalWireHandleDescriptor>,
    ): String {
        val canonical = buildString {
            token(SCHEMA_VERSION)
            token(CODEC_VERSION)
            token(PortalFrame.MAX_PAYLOAD.toString())
            token(PortalFrame.MAX_FDS.toString())
            token(PortalCodec.MAX_COLLECTION_ELEMENTS.toString())
            token(PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS.toString())
            token(serviceBinaryName)
            token(methods.size.toString())
            methods.forEach { method -> appendMethodFingerprint(method) }
            if (adapterIds.isNotEmpty()) {
                val sortedAdapters = adapterIds.sorted()
                token("adapters")
                token(sortedAdapters.size.toString())
                sortedAdapters.forEach { token(it) }
            }
            if (handles.isNotEmpty()) {
                val sortedHandles = handles.sortedBy { it.handleClassName }
                token("handles")
                token(sortedHandles.size.toString())
                sortedHandles.forEach { handle ->
                    token(handle.handleClassName)
                    token(handle.handleTypeId.toString())
                    token(handle.methods.size.toString())
                    handle.methods.forEach { method -> appendMethodFingerprint(method) }
                }
            }
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return "sha256:${HexFormat.of().formatHex(digest)}"
    }

    private fun StringBuilder.appendMethodFingerprint(method: PortalWireMethodDescriptor) {
        token(method.id.toString())
        token(method.name)
        token(method.parameters.size.toString())
        method.parameters.forEach { parameter ->
            token(parameter.nullable.toString())
            token(parameter.grantRoot.orEmpty())
            shape(parameter.kind)
        }
        token(method.reply.nullable.toString())
        if (method.reply.kind is Kind.Blob) {
            token("OUTBOUND_BLOB")
        }
        shape(method.reply.kind)
        val exceptions = method.exceptionTypeNames.sorted()
        token(exceptions.size.toString())
        exceptions.forEach { token(it) }
    }

    private fun StringBuilder.token(value: String) {
        append(value.length).append(':').append(value)
    }

    private fun StringBuilder.shape(kind: Kind) {
        token(kind::class.java.simpleName)
        when (kind) {
            is Kind.EnumT, is Kind.InputSnapshot, is Kind.EmptyObjectT, is Kind.AdaptedT, is Kind.HandleT -> namedShape(kind)
            is Kind.RecordT -> recordShape(kind)
            is Kind.SealedT -> sealedShape(kind)
            is Kind.CallbackT -> callbackShape(kind)
            is Kind.NullableT -> shape(kind.element)
            is Kind.OptionalT -> shape(kind.element)
            is Kind.ListT -> shape(kind.element)
            is Kind.SetT -> shape(kind.element)
            is Kind.MapT -> {
                shape(kind.key)
                shape(kind.value)
            }
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            Kind.ReadFd, Kind.Blob, Kind.UnitT,
            -> Unit
        }
    }

    private fun StringBuilder.namedShape(kind: Kind) {
        when (kind) {
            is Kind.EnumT -> {
                token(kind.typeName.canonicalName)
                token(kind.wireNames.size.toString())
                kind.wireNames.forEach { token(it) }
            }
            is Kind.InputSnapshot -> token(kind.maximumBytes.toString())
            is Kind.EmptyObjectT -> token(kind.typeName.canonicalName)
            is Kind.AdaptedT -> {
                token(kind.adapterId)
                token(kind.externalTypeName.canonicalName)
                shape(kind.wireKind)
            }
            is Kind.HandleT -> token(kind.typeName.canonicalName)
            is Kind.RecordT, is Kind.SealedT, is Kind.CallbackT, is Kind.NullableT, is Kind.OptionalT,
            is Kind.ListT, is Kind.SetT, is Kind.MapT,
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            Kind.ReadFd, Kind.Blob, Kind.UnitT,
            -> error("unexpected non-named kind: $kind")
        }
    }

    private fun StringBuilder.recordShape(kind: Kind.RecordT) {
        token(kind.typeName.canonicalName)
        token(kind.components.size.toString())
        kind.components.forEach { component ->
            token(component.name)
            shape(component.kind)
        }
    }

    private fun StringBuilder.sealedShape(kind: Kind.SealedT) {
        token(kind.typeName.canonicalName)
        token(kind.subtypes.size.toString())
        kind.subtypes.forEach { subtype ->
            token(subtype.tag.toString())
            shape(subtype.kind)
        }
    }

    private fun StringBuilder.callbackShape(kind: Kind.CallbackT) {
        token(kind.typeName.canonicalName)
        token(kind.methods.size.toString())
        kind.methods.forEach { method ->
            token(method.index.toString())
            token(method.name)
            token(method.jvmSignature)
            token(method.parameters.size.toString())
            method.parameters.forEach { param ->
                token(param.nullable.toString())
                shape(param.kind)
            }
            token(method.replyNullable.toString())
            shape(method.replyKind)
            val exceptions = method.exceptionTypeNames.sorted()
            token(exceptions.size.toString())
            exceptions.forEach { token(it) }
        }
    }
}
