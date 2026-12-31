@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Shared nullability inspector inspects java.lang.reflect AnnotatedType and method/field metadata.

package dev.mazewall.portal.spi.schema

import java.lang.classfile.AttributedElement
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.TypeAnnotation
import java.lang.reflect.AnnotatedArrayType
import java.lang.reflect.AnnotatedParameterizedType
import java.lang.reflect.AnnotatedType
import java.lang.reflect.AnnotatedWildcardType
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.lang.reflect.Parameter
import java.lang.reflect.RecordComponent

internal class ClassfileNullability(
    private val nullableFields: Set<String>,
    private val nullableRecordComponents: Set<String>,
    private val nullableReturns: Set<String>,
    private val nullableParams: Map<String, Set<Int>>,
    private val nullableFieldTypeArgs: Set<String>,
    private val nullableRecordComponentTypeArgs: Set<String>,
    private val nullableReturnTypeArgs: Set<String>,
    private val nullableParamTypeArgs: Map<String, Set<Int>>,
) {
    fun isFieldNullable(name: String): Boolean = name in nullableFields

    fun isRecordComponentNullable(name: String): Boolean = name in nullableRecordComponents

    fun isMethodReturnNullable(
        name: String,
        descriptor: String,
    ): Boolean = "$name$descriptor" in nullableReturns

    fun isMethodParamNullable(
        name: String,
        descriptor: String,
        index: Int,
        paramCount: Int,
    ): Boolean {
        val hits = nullableParams["$name$descriptor"] ?: return false
        return index in hits || (paramCount > 0 && index >= paramCount)
    }

    fun hasFieldNullableTypeArg(name: String): Boolean = name in nullableFieldTypeArgs

    fun hasRecordComponentNullableTypeArg(name: String): Boolean = name in nullableRecordComponentTypeArgs

    fun hasMethodReturnNullableTypeArg(
        name: String,
        descriptor: String,
    ): Boolean = "$name$descriptor" in nullableReturnTypeArgs

    fun hasMethodParamNullableTypeArg(
        name: String,
        descriptor: String,
        index: Int,
        paramCount: Int,
    ): Boolean {
        val hits = nullableParamTypeArgs["$name$descriptor"] ?: return false
        return index in hits || (paramCount > 0 && index >= paramCount)
    }

    companion object {
        private val EMPTY =
            ClassfileNullability(
                emptySet(),
                emptySet(),
                emptySet(),
                emptyMap(),
                emptySet(),
                emptySet(),
                emptySet(),
                emptyMap(),
            )

        val NULLABLE_ANNOTATION_NAMES: Set<String> =
            setOf(
                "org.jetbrains.annotations.Nullable",
                "org.jspecify.annotations.Nullable",
                "org.springframework.lang.Nullable",
                "javax.annotation.Nullable",
                "javax.annotation.CheckForNull",
                "jakarta.annotation.Nullable",
                "edu.umd.cs.findbugs.annotations.Nullable",
                "edu.umd.cs.findbugs.annotations.CheckForNull",
            )

        private val NULLABLE_ANNOTATION_DESCRIPTORS: Set<String> =
            NULLABLE_ANNOTATION_NAMES.mapTo(LinkedHashSet()) { "L${it.replace('.', '/')};" }

        private val CACHE: ClassValue<ClassfileNullability> =
            object : ClassValue<ClassfileNullability>() {
                override fun computeValue(type: Class<*>): ClassfileNullability = load(type)
            }

        fun forClass(type: Class<*>): ClassfileNullability = CACHE.get(type)

        fun findPojoGetter(
            owner: Class<*>,
            name: String,
        ): Method? {
            if (owner.getAnnotation(Metadata::class.java) != null) {
                val expected = BoundaryTypes.kotlinGetterName(name)
                return owner.methods.firstOrNull { it.name == expected && it.parameterCount == 0 }
            }
            val suffix = BoundaryTypes.capitalizeAscii(name)
            val candidateNames = listOf(name, "get$suffix", "is$suffix")
            return owner.methods.firstOrNull { it.name in candidateNames && it.parameterCount == 0 }
        }

        fun hasNullableTypeArgument(annotatedType: AnnotatedType?): Boolean =
            when (annotatedType) {
                null -> false
                is AnnotatedParameterizedType ->
                    annotatedType.annotatedActualTypeArguments.any {
                        BoundaryTypes.hasNullableAnnotation(it.annotations) || hasNullableTypeArgument(it)
                    }
                is AnnotatedArrayType ->
                    BoundaryTypes.hasNullableAnnotation(annotatedType.annotatedGenericComponentType.annotations) ||
                        hasNullableTypeArgument(annotatedType.annotatedGenericComponentType)
                is AnnotatedWildcardType ->
                    annotatedType.annotatedLowerBounds.any {
                        BoundaryTypes.hasNullableAnnotation(it.annotations) || hasNullableTypeArgument(it)
                    } ||
                        annotatedType.annotatedUpperBounds.any {
                            BoundaryTypes.hasNullableAnnotation(it.annotations) || hasNullableTypeArgument(it)
                        }
                else -> false
            }

        fun hasMethodParameterNullableTypeArgument(
            method: Method,
            index: Int,
        ): Boolean =
            hasNullableTypeArgument(method.parameters[index].annotatedType) ||
                forClass(method.declaringClass).hasMethodParamNullableTypeArg(method.name, method.descriptorString(), index, method.parameterCount)

        fun hasMethodReturnNullableTypeArgument(method: Method): Boolean =
            hasNullableTypeArgument(method.annotatedReturnType) ||
                forClass(method.declaringClass).hasMethodReturnNullableTypeArg(method.name, method.descriptorString())

        fun hasUnsupportedNullableTypeArgument(
            owner: Class<*>,
            index: Int,
            component: RecordComponent?,
            parameter: Parameter?,
        ): Boolean {
            val cf = forClass(owner)
            return when {
                component != null -> hasRecordComponentNullableTypeArg(owner, index, component, cf)
                parameter != null -> hasPojoParamNullableTypeArg(owner, index, parameter, cf)
                else -> false
            }
        }

        private fun hasRecordComponentNullableTypeArg(
            owner: Class<*>,
            index: Int,
            component: RecordComponent,
            cf: ClassfileNullability,
        ): Boolean {
            val field = owner.declaredFields.firstOrNull { it.name == component.name }
            val ctor = BoundaryTypes.findRecordCanonicalConstructor(owner)
            return hasNullableTypeArgument(component.annotatedType) ||
                hasNullableTypeArgument(component.accessor.annotatedReturnType) ||
                hasNullableTypeArgument(field?.annotatedType) ||
                hasNullableTypeArgument(ctor?.annotatedParameterTypes?.getOrNull(index)) ||
                cf.hasRecordComponentNullableTypeArg(component.name) ||
                cf.hasFieldNullableTypeArg(component.name) ||
                cf.hasMethodReturnNullableTypeArg(component.accessor.name, component.accessor.descriptorString()) ||
                (ctor != null && cf.hasMethodParamNullableTypeArg("<init>", ctor.descriptorString(), index, ctor.parameterCount))
        }

        private fun hasPojoParamNullableTypeArg(
            owner: Class<*>,
            index: Int,
            parameter: Parameter,
            cf: ClassfileNullability,
        ): Boolean {
            val name = parameter.name
            val field = owner.declaredFields.firstOrNull { it.name == name }
            val getter = findPojoGetter(owner, name)
            val ctor = parameter.declaringExecutable as? Constructor<*>
            return hasNullableTypeArgument(parameter.annotatedType) ||
                hasNullableTypeArgument(field?.annotatedType) ||
                hasNullableTypeArgument(getter?.annotatedReturnType) ||
                cf.hasFieldNullableTypeArg(name) ||
                (getter != null && cf.hasMethodReturnNullableTypeArg(getter.name, getter.descriptorString())) ||
                (ctor != null && cf.hasMethodParamNullableTypeArg("<init>", ctor.descriptorString(), index, ctor.parameterCount))
        }

        private fun load(type: Class<*>): ClassfileNullability {
            if (type.isPrimitive || type.isArray) return EMPTY
            val resource = "${type.name.replace('.', '/')}.class"
            val stream =
                type.classLoader?.getResourceAsStream(resource)
                    ?: ClassLoader.getSystemResourceAsStream(resource)
                    ?: return EMPTY
            val bytes = stream.use { it.readBytes() }
            return fromModel(ClassFile.of().parse(bytes))
        }

        private fun fromModel(model: ClassModel): ClassfileNullability {
            val fields = mutableSetOf<String>()
            val fieldTypeArgs = mutableSetOf<String>()
            for (field in model.fields()) {
                collectFieldNullability(field.fieldName().stringValue(), field, fields, fieldTypeArgs)
            }
            val components = mutableSetOf<String>()
            val componentTypeArgs = mutableSetOf<String>()
            model.findAttribute(Attributes.record()).ifPresent { recordAttr ->
                for (component in recordAttr.components()) {
                    collectFieldNullability(component.name().stringValue(), component, components, componentTypeArgs)
                }
            }
            val returns = mutableSetOf<String>()
            val returnTypeArgs = mutableSetOf<String>()
            val params = mutableMapOf<String, MutableSet<Int>>()
            val paramTypeArgs = mutableMapOf<String, MutableSet<Int>>()
            for (method in model.methods()) {
                collectMethodNullability(method, returns, returnTypeArgs, params, paramTypeArgs)
            }
            return ClassfileNullability(fields, components, returns, params, fieldTypeArgs, componentTypeArgs, returnTypeArgs, paramTypeArgs)
        }

        private fun collectFieldNullability(
            name: String,
            element: AttributedElement,
            nullable: MutableSet<String>,
            typeArgs: MutableSet<String>,
        ) {
            if (hasNullableAttr(element) || hasNullableTypeAttr(element, TypeAnnotation.TargetType.FIELD, null, nested = false)) {
                nullable.add(name)
            }
            if (hasNullableTypeAttr(element, TypeAnnotation.TargetType.FIELD, null, nested = true)) {
                typeArgs.add(name)
            }
        }

        private fun collectMethodNullability(
            method: java.lang.classfile.MethodModel,
            returns: MutableSet<String>,
            returnTypeArgs: MutableSet<String>,
            params: MutableMap<String, MutableSet<Int>>,
            paramTypeArgs: MutableMap<String, MutableSet<Int>>,
        ) {
            val key = method.methodName().stringValue() + method.methodType().stringValue()
            val paramCount = method.methodTypeSymbol().parameterCount()
            if (hasNullableAttr(method) || hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_RETURN, null, nested = false)) {
                returns.add(key)
            }
            if (hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_RETURN, null, nested = true)) {
                returnTypeArgs.add(key)
            }
            collectNullableParams(method, paramCount, params.getOrPut(key) { mutableSetOf() }, paramTypeArgs.getOrPut(key) { mutableSetOf() })
        }

        private fun hasNullableAttr(element: AttributedElement): Boolean {
            val vis = element.findAttribute(Attributes.runtimeVisibleAnnotations()).orElse(null)
            if (vis != null && vis.annotations().any { it.classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS }) {
                return true
            }
            val invis = element.findAttribute(Attributes.runtimeInvisibleAnnotations()).orElse(null)
            return invis != null && invis.annotations().any { it.classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS }
        }

        private fun hasNullableTypeAttr(
            element: AttributedElement,
            targetType: TypeAnnotation.TargetType,
            paramIndex: Int?,
            nested: Boolean,
        ): Boolean {
            val vis = element.findAttribute(Attributes.runtimeVisibleTypeAnnotations()).orElse(null)
            if (vis != null && matchesTypeAnnotation(vis.annotations(), targetType, paramIndex, nested)) return true
            val invis = element.findAttribute(Attributes.runtimeInvisibleTypeAnnotations()).orElse(null)
            return invis != null && matchesTypeAnnotation(invis.annotations(), targetType, paramIndex, nested)
        }

        private fun matchesTypeAnnotation(
            annotations: List<TypeAnnotation>,
            targetType: TypeAnnotation.TargetType,
            paramIndex: Int?,
            nested: Boolean,
        ): Boolean =
            annotations.any { ta ->
                val isNestedPath = ta.targetPath().any { it.typePathKind() != TypeAnnotation.TypePathComponent.Kind.INNER_TYPE }
                isNestedPath == nested &&
                    ta.targetInfo().targetType() == targetType &&
                    ta.annotation().classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS &&
                    (paramIndex == null || (ta.targetInfo() as? TypeAnnotation.FormalParameterTarget)?.formalParameterIndex() == paramIndex)
            }

        private fun collectNullableParams(
            method: AttributedElement,
            paramCount: Int,
            out: MutableSet<Int>,
            outTypeArgs: MutableSet<Int>,
        ) {
            method.findAttribute(Attributes.runtimeVisibleParameterAnnotations()).ifPresent { attr ->
                val list = attr.parameterAnnotations()
                val offset = (paramCount - list.size).coerceAtLeast(0)
                list.forEachIndexed { idx, anns ->
                    if (anns.any { it.classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS }) out.add(idx + offset)
                }
            }
            method.findAttribute(Attributes.runtimeInvisibleParameterAnnotations()).ifPresent { attr ->
                val list = attr.parameterAnnotations()
                val offset = (paramCount - list.size).coerceAtLeast(0)
                list.forEachIndexed { idx, anns ->
                    if (anns.any { it.classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS }) out.add(idx + offset)
                }
            }
            for (index in 0 until paramCount) {
                if (hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_FORMAL_PARAMETER, index, nested = false)) {
                    out.add(index)
                }
                if (hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_FORMAL_PARAMETER, index, nested = true)) {
                    outTypeArgs.add(index)
                }
            }
        }
    }
}

private fun Constructor<*>.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")V", separator = "") { it.descriptorString() }

private fun Method.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")${returnType.descriptorString()}", separator = "") { it.descriptorString() }
