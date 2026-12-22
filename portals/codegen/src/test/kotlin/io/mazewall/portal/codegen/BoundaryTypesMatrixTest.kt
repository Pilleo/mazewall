package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalInputSnapshotAdapter
import org.jetbrains.annotations.Nullable
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.File
import java.io.InputStream
import java.math.BigDecimal
import java.net.URI
import java.nio.file.Path
import java.time.Instant
import java.util.Date
import java.util.UUID
import javax.net.SocketFactory
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class BoundaryTypesMatrixTest {
    public enum class SampleColor {
        RED,
        BLUE,
    }

    public class PublicFieldDto(
        @JvmField public val label: String,
    )

    public class BooleanIsPropertyDto(
        public val isEnabled: Boolean,
    )

    public class ExplicitBooleanGetterDto(
        active: Boolean,
    ) {
        private val active: Boolean = active

        public fun isActive(): Boolean = active
    }

    public class BoxedBooleanDto(
        public val flag: Boolean,
    )

    public class RecursiveDto(
        public val self: RecursiveDto,
    )

    public class OuterWithInner {
        public inner class NonStaticInnerDto(
            public val label: String,
        )
    }

    private class NonPublicEnclosing {
        public class NestedUnderNonPublic(
            public val label: String,
        )
    }

    private class NonPublicDto(
        public val label: String,
    )

    @JvmRecord
    public data class NullableRecordDto(
        val name: String?,
    )

    @JvmRecord
    public data class AnnotatedNullableRecordDto(
        @param:Nullable val name: String,
    )

    public class NullablePojoFieldDto(
        name: String?,
    ) {
        @field:Nullable
        public val name: String? = name
    }

    public class NullablePojoGetterDto(
        name: String?,
    ) {
        private val name: String? = name

        @Nullable
        public fun getName(): String? = name
    }

    public class IncompatibleAccessorDto(
        count: Int,
    ) {
        private val count: Int = count

        public fun getCount(): String = count.toString()
    }

    public class MissingAccessorDto(
        count: Int,
    ) {
        @Suppress("unused")
        private val count: Int = count
    }

    public class NonBackingFieldDto(
        @Suppress("unused") count: Int,
    ) {
        public val count: Int
            get() = 1
    }

    public class MultiCtorDto(
        public val name: String,
    ) {
        public constructor(
            name: String,
            count: Int,
        ) : this(name + count)
    }

    public interface TypeCarrier {
        public fun <T> typeVariable(value: T)

        public fun <T> genericArray(value: Array<T>)

        public fun wildcard(value: List<*>)

        public fun setOfStrings(value: Set<String>)

        public fun mapOfBytes(value: Map<ByteArray, String>)

        public fun listOfStrings(value: List<String>)

        public fun listOfInts(value: List<Int>)

        public fun listOfBoxedInts(value: List<Int>)

        public fun mapOfStringsToInts(value: Map<String, Int>)

        public fun mapOfStringsToStrings(value: Map<String, String>)

        public fun functionParam(value: (String) -> Int)
    }

    private fun paramType(name: String) =
        TypeCarrier::class.java.methods
            .single { it.name == name }
            .genericParameterTypes[0]

    @Test
    fun `kindOf handles Class and Type overloads for scalars unit ReadFd and enums`() {
        assertEquals(BoundaryTypes.Kind.UnitT, BoundaryTypes.kindOf(Void.TYPE))
        assertEquals(BoundaryTypes.Kind.UnitT, BoundaryTypes.kindOf(Void::class.java))
        assertEquals(BoundaryTypes.Kind.ReadFd, BoundaryTypes.kindOf(Capability.ReadFd::class.java))
        assertEquals(BoundaryTypes.Kind.StringT, BoundaryTypes.kindOf(String::class.java))
        assertEquals(BoundaryTypes.Kind.UuidT, BoundaryTypes.kindOf(UUID::class.java))
        assertEquals(BoundaryTypes.Kind.InstantT, BoundaryTypes.kindOf(Instant::class.java))
        assertEquals(BoundaryTypes.Kind.BigDecimalT, BoundaryTypes.kindOf(BigDecimal::class.java))
        assertEquals(BoundaryTypes.Kind.BytesT, BoundaryTypes.kindOf(ByteArray::class.java))

        val enumKind = assertIs<BoundaryTypes.Kind.EnumT>(BoundaryTypes.kindOf(SampleColor::class.java))
        assertEquals(listOf("BLUE", "RED"), enumKind.wireNames)

        val listKind = assertIs<BoundaryTypes.Kind.ListT>(BoundaryTypes.kindOf(paramType("listOfStrings")))
        assertEquals(BoundaryTypes.Kind.StringT, listKind.element)
    }

    @Test
    fun `PathContext formats unspecified return parameter and nested field paths`() {
        val unspecified = BoundaryTypes.PathContext.unspecified("root")
        assertEquals("root", unspecified.toString())
        assertEquals(
            "root.a.[].{key}.{value}",
            unspecified
            .field("a")
            .element()
            .mapKey()
            .mapValue()
            .toString(),
        )

        val param = BoundaryTypes.PathContext.parameter("Svc", "call", "req").field("name")
        assertEquals("Svc.call.req.name (Svc.call parameter req field name)", param.toString())

        val ret = BoundaryTypes.PathContext.returnType("Svc", "call")
        assertEquals("Svc.call.return (Svc.call return)", ret.toString())
    }

    @Test
    fun `validates InputSnapshot and RecordT invariants and non-InputStream snapshot rejection`() {
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.Kind.InputSnapshot(-1) }
        assertEquals(0, BoundaryTypes.Kind.InputSnapshot(0).maximumBytes)
        assertFailsWith<IllegalArgumentException> {
            BoundaryTypes.Kind.RecordT(ClassName("pkg", "Empty"), emptyList())
        }

        val ctx = BoundaryTypes.PathContext.parameter("Svc", "upload", "data")
        val snapshot = PortalInputSnapshotAdapter(64)
        val ok = BoundaryTypes.kindOfParameter(InputStream::class.java, ctx, snapshot)
        assertEquals(BoundaryTypes.Kind.InputSnapshot(64), ok)

        val bad = assertFailsWith<IllegalArgumentException> {
            BoundaryTypes.kindOfParameter(String::class.java, ctx, snapshot)
        }
        assertTrue(bad.message.orEmpty().contains("InputStream"))
    }

    @Test
    fun `rejects schema nesting depth above 32`() {
        var ctx = BoundaryTypes.PathContext.unspecified("root")
        repeat(33) { index -> ctx = ctx.field("f$index") }
        val failure = assertFailsWith<IllegalArgumentException> {
            BoundaryTypes.kindOfValue(String::class.java, ctx)
        }
        assertTrue(failure.message.orEmpty().contains("32"))
    }

    @Test
    fun `rejects unresolved generic types Void values Set Map with ByteArray key and non-byte arrays`() {
        val typeVarFailure = assertFailsWith<IllegalArgumentException> {
            BoundaryTypes.kindOfValue(paramType("typeVariable"))
        }
        assertTrue(typeVarFailure.message.orEmpty().contains("type variable"))

        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(paramType("genericArray")) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(paramType("wildcard")) }

        val voidValue = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(Void::class.java) }
        assertTrue(voidValue.message.orEmpty().contains("return type"))

        val readFdValue = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(Capability.ReadFd::class.java) }
        assertTrue(readFdValue.message.orEmpty().contains("inbound parameter"))

        val setFailure = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(paramType("setOfStrings")) }
        assertTrue(setFailure.message.orEmpty().contains("List<T> and Map<K,V>"))

        val mapKeyFailure = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(paramType("mapOfBytes")) }
        assertTrue(mapKeyFailure.message.orEmpty().contains("map key"))

        val arrayFailure = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(Array<String>::class.java) }
        assertTrue(arrayFailure.message.orEmpty().contains("byte[]"))
    }

    @Test
    fun `rejects local anonymous non-public non-static inner non-public enclosing recursive and multi-ctor classes`() {
        class LocalDto(
            @Suppress("unused") val value: String,
        )
        val anonymous = object {}

        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(LocalDto::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(anonymous.javaClass) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NonPublicDto::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(OuterWithInner.NonStaticInnerDto::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NonPublicEnclosing.NestedUnderNonPublic::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(MultiCtorDto::class.java) }

        val recursive = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(RecursiveDto::class.java) }
        assertTrue(recursive.message.orEmpty().contains("recursive"))
    }

    @ParameterizedTest
    @ValueSource(
        classes = [
            File::class,
            Path::class,
            URI::class,
            Date::class,
            SocketFactory::class,
            Any::class,
            Class::class,
        ],
    )
    fun `rejects forbidden JDK classes`(forbidden: Class<*>) {
        val failure = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(forbidden) }
        val message = failure.message.orEmpty()
        assertTrue(message.contains("forbids type") || message.contains("is not constructible"), message)
    }

    @Test
    fun `rejects kotlin function types`() {
        val failure = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(paramType("functionParam")) }
        val message = failure.message.orEmpty()
        assertTrue(message.contains("forbids type") || message.contains("forbids generic type") || message.contains("is not constructible"), message)
    }

    @Test
    fun `supports public field reader boolean is-prefix accessor and boxed Boolean`() {
        val fieldRecord = assertIs<BoundaryTypes.Kind.RecordT>(BoundaryTypes.kindOfValue(PublicFieldDto::class.java))
        assertEquals(BoundaryTypes.Kind.Reader.Field("label"), fieldRecord.components.single().reader)

        val boolProp = assertIs<BoundaryTypes.Kind.RecordT>(BoundaryTypes.kindOfValue(BooleanIsPropertyDto::class.java))
        assertEquals(BoundaryTypes.Kind.Reader.KotlinProperty("isEnabled"), boolProp.components.single().reader)

        val boolMethod = assertIs<BoundaryTypes.Kind.RecordT>(BoundaryTypes.kindOfValue(ExplicitBooleanGetterDto::class.java))
        assertEquals(BoundaryTypes.Kind.Reader.Method("isActive"), boolMethod.components.single().reader)

        val boxedBool = assertIs<BoundaryTypes.Kind.RecordT>(BoundaryTypes.kindOfValue(BoxedBooleanDto::class.java))
        assertEquals(BoundaryTypes.Kind.BooleanT, boxedBool.components.single().kind)
    }

    @Test
    fun `rejects nullable record and POJO components incompatible accessors missing accessors and non-backing fields`() {
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NullableRecordDto::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NullablePojoFieldDto::class.java) }
        assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NullablePojoGetterDto::class.java) }

        val incompatible = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(IncompatibleAccessorDto::class.java) }
        assertTrue(incompatible.message.orEmpty().contains("type-compatible reader"))

        val missing = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(MissingAccessorDto::class.java) }
        assertTrue(missing.message.orEmpty().contains("public readable accessor"))

        val nonBacking = assertFailsWith<IllegalArgumentException> { BoundaryTypes.kindOfValue(NonBackingFieldDto::class.java) }
        assertTrue(nonBacking.message.orEmpty().contains("constructor-backed property"))
    }

    @Test
    fun `sameGenericBoundaryType handles boxing parameterized types and mismatches`() {
        assertTrue(BoundaryTypes.sameGenericBoundaryType(Int::class.javaPrimitiveType!!, Int::class.javaObjectType))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(Int::class.javaPrimitiveType!!, String::class.java))
        assertTrue(BoundaryTypes.sameGenericBoundaryType(paramType("listOfStrings"), paramType("listOfStrings")))
        assertTrue(BoundaryTypes.sameGenericBoundaryType(paramType("listOfInts"), paramType("listOfBoxedInts")))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(paramType("listOfStrings"), paramType("listOfInts")))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(paramType("listOfStrings"), paramType("mapOfStringsToStrings")))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(paramType("mapOfStringsToInts"), paramType("mapOfStringsToStrings")))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(paramType("listOfStrings"), String::class.java))
        assertFalse(BoundaryTypes.sameGenericBoundaryType(paramType("typeVariable"), paramType("typeVariable")))
    }
}
