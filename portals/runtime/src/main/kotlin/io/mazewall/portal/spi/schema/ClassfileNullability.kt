package io.mazewall.portal.spi.schema

import java.lang.classfile.AttributedElement
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.TypeAnnotation

internal class ClassfileNullability(
    private val nullableFields: Set<String>,
    private val nullableRecordComponents: Set<String>,
    private val nullableReturns: Set<String>,
    private val nullableParams: Map<String, Set<Int>>,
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

    companion object {
        private val EMPTY = ClassfileNullability(emptySet(), emptySet(), emptySet(), emptyMap())

        val NULLABLE_ANNOTATION_NAMES: Set<String> =
            setOf(
                "org.jetbrains.annotations.Nullable",
                "org.jspecify.annotations.Nullable",
                "javax.annotation.Nullable",
                "jakarta.annotation.Nullable",
            )

        private val NULLABLE_ANNOTATION_DESCRIPTORS: Set<String> =
            NULLABLE_ANNOTATION_NAMES.mapTo(LinkedHashSet()) { "L${it.replace('.', '/')};" }

        private val CACHE: ClassValue<ClassfileNullability> =
            object : ClassValue<ClassfileNullability>() {
                override fun computeValue(type: Class<*>): ClassfileNullability = load(type)
            }

        fun forClass(type: Class<*>): ClassfileNullability = CACHE.get(type)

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
            for (field in model.fields()) {
                if (hasNullableAttr(field) || hasNullableTypeAttr(field, TypeAnnotation.TargetType.FIELD, paramIndex = null)) {
                    fields.add(field.fieldName().stringValue())
                }
            }
            val components = mutableSetOf<String>()
            model.findAttribute(Attributes.record()).ifPresent { recordAttr ->
                for (component in recordAttr.components()) {
                    if (hasNullableAttr(component) || hasNullableTypeAttr(component, TypeAnnotation.TargetType.FIELD, paramIndex = null)) {
                        components.add(component.name().stringValue())
                    }
                }
            }
            val returns = mutableSetOf<String>()
            val params = mutableMapOf<String, MutableSet<Int>>()
            for (method in model.methods()) {
                val key = method.methodName().stringValue() + method.methodType().stringValue()
                val paramCount = method.methodTypeSymbol().parameterCount()
                if (hasNullableAttr(method) || hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_RETURN, paramIndex = null)) {
                    returns.add(key)
                }
                collectNullableParams(method, paramCount, params.getOrPut(key) { mutableSetOf() })
            }
            return ClassfileNullability(fields, components, returns, params)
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
        ): Boolean {
            val vis = element.findAttribute(Attributes.runtimeVisibleTypeAnnotations()).orElse(null)
            if (vis != null && matchesTypeAnnotation(vis.annotations(), targetType, paramIndex)) return true
            val invis = element.findAttribute(Attributes.runtimeInvisibleTypeAnnotations()).orElse(null)
            return invis != null && matchesTypeAnnotation(invis.annotations(), targetType, paramIndex)
        }

        private fun matchesTypeAnnotation(
            annotations: List<TypeAnnotation>,
            targetType: TypeAnnotation.TargetType,
            paramIndex: Int?,
        ): Boolean =
            annotations.any { ta ->
                ta.targetPath().isEmpty() &&
                    ta.targetInfo().targetType() == targetType &&
                    ta.annotation().classSymbol().descriptorString() in NULLABLE_ANNOTATION_DESCRIPTORS &&
                    (paramIndex == null || (ta.targetInfo() as? TypeAnnotation.FormalParameterTarget)?.formalParameterIndex() == paramIndex)
            }

        private fun collectNullableParams(
            method: AttributedElement,
            paramCount: Int,
            out: MutableSet<Int>,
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
                if (hasNullableTypeAttr(method, TypeAnnotation.TargetType.METHOD_FORMAL_PARAMETER, index)) {
                    out.add(index)
                }
            }
        }
    }
}
