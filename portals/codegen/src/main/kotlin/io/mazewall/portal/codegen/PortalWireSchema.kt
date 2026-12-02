package io.mazewall.portal.codegen

import io.mazewall.portal.PortalCodec
import io.mazewall.portal.PortalFrame
import io.mazewall.portal.PortalRequestWriter
import io.mazewall.portal.codegen.BoundaryTypes.Kind
import java.security.MessageDigest
import java.util.HexFormat

internal object PortalWireSchema {
    // Schema version governs this representation. Codec version governs wire encoding rules.
    private const val SCHEMA_VERSION = "portal-schema-1"
    private const val CODEC_VERSION = "portal-codec-1"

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
                token(method.parameters.size.toString())
                method.parameters.forEach { parameter ->
                    token(parameter.nullable.toString())
                    shape(parameter.kind)
                }
                token(method.returnNullable.toString())
                shape(method.returnKind)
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
