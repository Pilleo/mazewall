package io.mazewall.portal.codegen

import io.mazewall.portal.codegen.BoundaryTypes.Kind
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalGeneratedNames
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalRequestWriter
import java.security.MessageDigest
import java.util.HexFormat

internal object PortalWireSchema {
    // Schema version governs this representation. Codec version governs wire encoding rules.
    private const val SCHEMA_VERSION = "portal-schema-1"
    private const val CODEC_VERSION = "portal-codec-1"

    fun describe(
        schema: PortalServiceSchema,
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
                appendLine("  method=${method.method.name} id=${method.id}")
                appendLine("    request receiver=worker kind=Request capabilitySlots=${method.request.capabilityCount}")
                method.request.parameters.forEach { parameter ->
                    describeShape("parameter.${parameter.sourceName}", parameter.kind, parameter.nullable)
                }
                appendLine("    reply receiver=host kind=Response capabilitySlots=0")
                describeShape("return", method.reply.kind, method.reply.nullable)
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
            is Kind.RecordT -> {
                appendLine("$field record=${kind.typeName.canonicalName}")
                kind.components.forEach { component -> describeShape("$path.${component.name}", component.kind) }
            }
            is Kind.ListT -> {
                appendLine(field)
                describeShape("$path[]", kind.element)
            }
            is Kind.MapT -> {
                appendLine(field)
                describeShape("$path{key}", kind.key)
                describeShape("$path{value}", kind.value)
            }
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT, Kind.ReadFd, Kind.UnitT,
            -> appendLine(field)
        }
    }

    fun fingerprint(schema: PortalServiceSchema): String {
        val canonical = buildString {
            token(SCHEMA_VERSION)
            token(CODEC_VERSION)
            token(PortalFrame.MAX_PAYLOAD.toString())
            token(PortalFrame.MAX_FDS.toString())
            token(PortalCodec.MAX_COLLECTION_ELEMENTS.toString())
            token(PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS.toString())
            token(schema.service.name)
            token(schema.methods.size.toString())
            schema.methods.forEach { method ->
                token(method.id.toString())
                token(method.method.name)
                token(
                    method.request.parameters.size
                    .toString(),
                )
                method.request.parameters.forEach { parameter ->
                    token(parameter.nullable.toString())
                    token(parameter.grantRoot.orEmpty())
                    shape(parameter.kind)
                }
                token(method.reply.nullable.toString())
                shape(method.reply.kind)
                val exceptions = method.method.exceptionTypes
                    .map { it.name }
                    .sorted()
                token(exceptions.size.toString())
                exceptions.forEach { token(it) }
            }
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return "sha256:${HexFormat.of().formatHex(digest)}"
    }

    private fun StringBuilder.token(value: String) {
        append(value.length).append(':').append(value)
    }

    private fun StringBuilder.shape(kind: Kind) {
        token(kind::class.java.simpleName)
        when (kind) {
            is Kind.EnumT -> {
                token(kind.typeName.canonicalName)
                token(kind.wireNames.size.toString())
                kind.wireNames.forEach { token(it) }
            }
            is Kind.InputSnapshot -> token(kind.maximumBytes.toString())
            is Kind.RecordT -> {
                token(kind.typeName.canonicalName)
                token(kind.components.size.toString())
                kind.components.forEach { component ->
                    token(component.name)
                    shape(component.kind)
                }
            }
            is Kind.ListT -> shape(kind.element)
            is Kind.MapT -> {
                shape(kind.key)
                shape(kind.value)
            }
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT, Kind.ReadFd, Kind.UnitT,
            -> Unit
        }
    }
}
