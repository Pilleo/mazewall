@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen Kotlin nullability inspector delegates to java.lang.reflect metadata via kotlin-reflect.

package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import io.mazewall.portal.PortalInputSnapshotAdapter
import io.mazewall.portal.spi.schema.BoundaryTypeName
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import java.lang.reflect.Modifier
import java.lang.reflect.Parameter
import java.lang.reflect.RecordComponent
import java.lang.reflect.Type
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.jvm.kotlinFunction
import io.mazewall.portal.spi.schema.BoundaryTypes as SharedBoundaryTypes

internal fun BoundaryTypeName.toKotlinPoetClassName(): ClassName = ClassName(packageName, simpleNames)

internal object KotlinBoundaryNullability : SharedBoundaryTypes.NullableInspector {
    override fun isRecordComponentNullable(
        owner: Class<*>,
        index: Int,
        component: RecordComponent,
    ): Boolean {
        val constructor = SharedBoundaryTypes.findRecordCanonicalConstructor(owner)
        val kParams = constructor?.kotlinFunction?.parameters?.filter { it.kind == KParameter.Kind.VALUE }
        val kParam = kParams?.getOrNull(index)
        return kParam?.type?.let(::containsNullableType) == true ||
            SharedBoundaryTypes.AnnotationNullableInspector.isRecordComponentNullable(owner, index, component)
    }

    override fun isPojoComponentNullable(
        owner: Class<*>,
        index: Int,
        parameter: Parameter,
        name: String,
    ): Boolean {
        val constructor = owner.constructors.firstOrNull { Modifier.isPublic(it.modifiers) && it.parameterCount > 0 }
        val kParams = constructor?.kotlinFunction?.parameters?.filter { it.kind == KParameter.Kind.VALUE }
        val kParam = kParams?.getOrNull(index)
        val suffix = name.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
        val candidateNames = listOf(name, "get$suffix", "is$suffix")
        val getter = owner.methods.firstOrNull { it.name in candidateNames && it.parameterCount == 0 }
        return kParam?.type?.let(::containsNullableType) == true ||
            getter?.kotlinFunction?.returnType?.let(::containsNullableType) == true ||
            SharedBoundaryTypes.AnnotationNullableInspector.isPojoComponentNullable(owner, index, parameter, name)
    }

    private fun containsNullableType(type: KType): Boolean = type.isMarkedNullable || type.arguments.any { it.type?.let(::containsNullableType) == true }
}

internal object BoundaryTypes {
    const val READ_FD: String = SharedBoundaryTypes.READ_FD

    fun kindOfParameter(
        type: Type,
        context: PathContext,
        snapshot: PortalInputSnapshotAdapter? = null,
    ): Kind.Parameter = SharedBoundaryTypes.kindOfParameter(type, context, snapshot, KotlinBoundaryNullability)

    fun kindOfResult(
        type: Type,
        context: PathContext,
    ): Kind.Result = SharedBoundaryTypes.kindOfResult(type, context, KotlinBoundaryNullability)

    fun kindOfValue(
        type: Type,
        context: PathContext = PathContext.unspecified(type.typeName),
        stack: MutableSet<String> = mutableSetOf(),
    ): Kind.Value = SharedBoundaryTypes.kindOfValue(type, context, stack, KotlinBoundaryNullability)

    fun kindOf(
        type: Type,
        stack: MutableSet<String> = mutableSetOf(),
    ): Kind = SharedBoundaryTypes.kindOf(type, stack, KotlinBoundaryNullability)

    fun kindOf(
        type: Class<*>,
        stack: MutableSet<String> = mutableSetOf(),
    ): Kind = SharedBoundaryTypes.kindOf(type, stack, KotlinBoundaryNullability)

    internal fun sameGenericBoundaryType(
        actual: Type,
        expected: Type,
    ): Boolean = SharedBoundaryTypes.sameGenericBoundaryType(actual, expected)
}
