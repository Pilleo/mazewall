// @ref: docs/architecture/portals.md
package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind

internal object BoundaryTypeTables {
    val BOXED_PRIMITIVES: Map<Class<*>, Class<*>> =
        mapOf(
            java.lang.Boolean.TYPE to Boolean::class.javaObjectType,
            java.lang.Byte.TYPE to Byte::class.javaObjectType,
            java.lang.Short.TYPE to Short::class.javaObjectType,
            java.lang.Integer.TYPE to Int::class.javaObjectType,
            java.lang.Long.TYPE to Long::class.javaObjectType,
            java.lang.Float.TYPE to Float::class.javaObjectType,
            java.lang.Double.TYPE to Double::class.javaObjectType,
            java.lang.Character.TYPE to Char::class.javaObjectType,
            Void.TYPE to Void::class.java,
        )

    val scalarValueKinds: Map<Class<*>?, Kind.Value> =
        mapOf(
            Boolean::class.javaPrimitiveType to Kind.BooleanT,
            Boolean::class.javaObjectType to Kind.BooleanT,
            Byte::class.javaPrimitiveType to Kind.ByteT,
            Byte::class.javaObjectType to Kind.ByteT,
            Short::class.javaPrimitiveType to Kind.ShortT,
            Short::class.javaObjectType to Kind.ShortT,
            Int::class.javaPrimitiveType to Kind.IntT,
            Int::class.javaObjectType to Kind.IntT,
            Long::class.javaPrimitiveType to Kind.LongT,
            Long::class.javaObjectType to Kind.LongT,
            Float::class.javaPrimitiveType to Kind.FloatT,
            Float::class.javaObjectType to Kind.FloatT,
            Double::class.javaPrimitiveType to Kind.DoubleT,
            Double::class.javaObjectType to Kind.DoubleT,
            Char::class.javaPrimitiveType to Kind.CharT,
            Char::class.javaObjectType to Kind.CharT,
            String::class.java to Kind.StringT,
            ByteArray::class.java to Kind.BytesT,
            java.util.UUID::class.java to Kind.UuidT,
            java.time.Instant::class.java to Kind.InstantT,
            java.time.LocalDate::class.java to Kind.LocalDateT,
            java.time.LocalTime::class.java to Kind.LocalTimeT,
            java.time.LocalDateTime::class.java to Kind.LocalDateTimeT,
            java.time.OffsetDateTime::class.java to Kind.OffsetDateTimeT,
            java.time.ZonedDateTime::class.java to Kind.ZonedDateTimeT,
            java.time.Duration::class.java to Kind.DurationT,
            java.time.Period::class.java to Kind.PeriodT,
            java.net.URI::class.java to Kind.UriT,
            java.math.BigDecimal::class.java to Kind.BigDecimalT,
            java.math.BigInteger::class.java to Kind.BigIntegerT,
            IntArray::class.java to Kind.IntArrayT,
            LongArray::class.java to Kind.LongArrayT,
            FloatArray::class.java to Kind.FloatArrayT,
            DoubleArray::class.java to Kind.DoubleArrayT,
        )

    val MAP_KEY_EXCLUDED_SCALARS: Set<Kind.Value> =
        setOf(Kind.BytesT, Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT)

    val BUILT_IN_CONTAINERS: Set<Class<*>> =
        setOf(List::class.java, Set::class.java, java.util.Optional::class.java, Map::class.java)
}
