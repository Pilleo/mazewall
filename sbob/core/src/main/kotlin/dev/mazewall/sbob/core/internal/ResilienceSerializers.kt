package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object SinkSiteTierSerializer : KSerializer<SinkSiteTier> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("SinkSiteTier", PrimitiveKind.STRING)

    override fun serialize(
        encoder: Encoder,
        value: SinkSiteTier,
    ) = encoder.encodeString(value.name)

    override fun deserialize(decoder: Decoder): SinkSiteTier = SinkSiteTier.valueOf(decoder.decodeString())
}

internal object JvmEffectSerializer : KSerializer<JvmEffect> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("JvmEffect", PrimitiveKind.STRING)

    override fun serialize(
        encoder: Encoder,
        value: JvmEffect,
    ) = encoder.encodeString(value.name)

    override fun deserialize(decoder: Decoder): JvmEffect = JvmEffect.valueOf(decoder.decodeString())
}
