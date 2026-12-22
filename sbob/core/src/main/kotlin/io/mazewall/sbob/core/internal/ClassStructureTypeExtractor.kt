package io.mazewall.sbob.core.internal

import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.FieldModel
import java.lang.classfile.MethodModel
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.classfile.constantpool.ClassEntry
import java.lang.classfile.constantpool.MethodTypeEntry
import java.lang.classfile.constantpool.NameAndTypeEntry
import java.lang.constant.ClassDesc
import java.util.Optional

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Extracts JVM internal class names structurally referenced by a [ClassModel] in two JVMS tiers:
 * Tier 1 (`extractDefineTimeTypes`) for §5.3.5 `defineClass` / §5.4.4 `NestHost` / class annotations,
 * and Tier 2 (`extractLinkTimeTypes`) for §5.4.1 linking/verification constant-pool `ClassEntry`
 * and field/method/signature metadata on initialized classes.
 */
internal object ClassStructureTypeExtractor {
    private const val SYNTHESIZED_ANNOTATION = "org/springframework/core/annotation/SynthesizedAnnotation"
    private val genericSignatureTypeRegex = Regex("""L([a-zA-Z0-9_/$]+)[<;]""")

    fun stripArrayComponent(raw: String): String? =
        when {
            raw.isEmpty() -> null
            raw[0] == '[' -> stripArrayElement(raw)
            raw.startsWith('L') && raw.endsWith(';') -> raw.substring(1, raw.length - 1).ifEmpty { null }
            else -> raw
        }

    private fun stripArrayElement(raw: String): String? {
        var idx = 0
        while (idx < raw.length && raw[idx] == '[') {
            idx++
        }
        return if (idx < raw.length && raw[idx] == 'L' && raw.endsWith(';')) {
            raw.substring(idx + 1, raw.length - 1).ifEmpty { null }
        } else {
            null
        }
    }

    fun extractDescriptorTypes(
        descriptor: String,
        out: MutableCollection<String>,
    ) {
        var i = 0
        while (i < descriptor.length) {
            if (descriptor[i] == 'L') {
                val semi = descriptor.indexOf(';', i + 1)
                if (semi < 0) {
                    break
                }
                if (semi > i + 1) {
                    out.add(descriptor.substring(i + 1, semi))
                }
                i = semi + 1
            } else {
                i++
            }
        }
    }

    fun extractGenericSignatureTypes(
        rawSignature: String,
        out: MutableCollection<String>,
    ) {
        for (match in genericSignatureTypeRegex.findAll(rawSignature)) {
            out.add(match.groupValues[1])
        }
    }

    fun extractDefineTimeTypes(model: ClassModel): Set<String> {
        val out = LinkedHashSet<String>()
        model.superclass().ifPresent { stripArrayComponent(it.asInternalName())?.let(out::add) }
        for (iface in model.interfaces()) {
            stripArrayComponent(iface.asInternalName())?.let(out::add)
        }
        model.findAttribute(Attributes.nestHost()).ifPresent { nest ->
            stripArrayComponent(nest.nestHost().asInternalName())?.let(out::add)
        }
        collectAnnotations(model.findAttribute(Attributes.runtimeVisibleAnnotations()), out)
        if ((model.flags().flagsMask() and ClassFile.ACC_ANNOTATION) != 0) {
            collectAnnotationMemberDefaults(model, out)
        }
        return out
    }

    private fun collectAnnotationMemberDefaults(
        model: ClassModel,
        out: MutableCollection<String>,
    ) {
        for (method in model.methods()) {
            extractDescriptorTypes(method.methodTypeSymbol().descriptorString(), out)
            method.findAttribute(Attributes.annotationDefault()).ifPresent { def ->
                collectAnnotationValue(def.defaultValue(), out)
            }
        }
    }

    fun extractLinkTimeTypes(model: ClassModel): Set<String> {
        val out = LinkedHashSet<String>()
        for (entry in model.constantPool()) {
            when (entry) {
                is ClassEntry -> stripArrayComponent(entry.asInternalName())?.let(out::add)
                is NameAndTypeEntry -> extractDescriptorTypes(entry.type().stringValue(), out)
                is MethodTypeEntry -> extractDescriptorTypes(entry.descriptor().stringValue(), out)
                else -> Unit
            }
        }
        model.findAttribute(Attributes.signature()).ifPresent { sig ->
            extractGenericSignatureTypes(sig.signature().stringValue(), out)
        }
        for (field in model.fields()) {
            collectFieldTypes(field, out)
        }
        for (method in model.methods()) {
            collectMethodTypes(method, out)
        }
        return out
    }

    private fun collectFieldTypes(
        field: FieldModel,
        out: MutableCollection<String>,
    ) {
        extractDescriptorTypes(field.fieldTypeSymbol().descriptorString(), out)
        field.findAttribute(Attributes.signature()).ifPresent { sig ->
            extractGenericSignatureTypes(sig.signature().stringValue(), out)
        }
        collectAnnotations(field.findAttribute(Attributes.runtimeVisibleAnnotations()), out)
    }

    private fun collectMethodTypes(
        method: MethodModel,
        out: MutableCollection<String>,
    ) {
        extractDescriptorTypes(method.methodTypeSymbol().descriptorString(), out)
        method.findAttribute(Attributes.exceptions()).ifPresent { exAttr ->
            for (ex in exAttr.exceptions()) {
                stripArrayComponent(ex.asInternalName())?.let(out::add)
            }
        }
        method.findAttribute(Attributes.signature()).ifPresent { sig ->
            extractGenericSignatureTypes(sig.signature().stringValue(), out)
        }
        collectAnnotations(method.findAttribute(Attributes.runtimeVisibleAnnotations()), out)
        method.findAttribute(Attributes.runtimeVisibleParameterAnnotations()).ifPresent { paramAttr ->
            for (paramAnns in paramAttr.parameterAnnotations()) {
                for (ann in paramAnns) {
                    collectAnnotation(ann, out)
                }
            }
        }
    }

    fun extractDefineTimeAnnotationEnums(model: ClassModel): Set<String> {
        val enums = LinkedHashSet<String>()
        collectAnnotations(model.findAttribute(Attributes.runtimeVisibleAnnotations()), out = null, enumsOut = enums)
        if ((model.flags().flagsMask() and ClassFile.ACC_ANNOTATION) != 0) {
            for (method in model.methods()) {
                method.findAttribute(Attributes.annotationDefault()).ifPresent { def ->
                    collectAnnotationValue(def.defaultValue(), out = null, enumsOut = enums)
                }
            }
        }
        return enums
    }

    fun extractAnnotationEnumTypes(model: ClassModel): Set<String> {
        val enums = LinkedHashSet<String>()
        collectAnnotations(model.findAttribute(Attributes.runtimeVisibleAnnotations()), out = null, enumsOut = enums)
        for (field in model.fields()) {
            collectAnnotations(field.findAttribute(Attributes.runtimeVisibleAnnotations()), out = null, enumsOut = enums)
        }
        for (method in model.methods()) {
            collectMethodAnnotationEnums(method, enums)
        }
        return enums
    }

    private fun collectMethodAnnotationEnums(
        method: MethodModel,
        enums: MutableCollection<String>,
    ) {
        collectAnnotations(method.findAttribute(Attributes.runtimeVisibleAnnotations()), out = null, enumsOut = enums)
        method.findAttribute(Attributes.annotationDefault()).ifPresent { def ->
            collectAnnotationValue(def.defaultValue(), out = null, enumsOut = enums)
        }
        method.findAttribute(Attributes.runtimeVisibleParameterAnnotations()).ifPresent { paramAttr ->
            for (paramAnns in paramAttr.parameterAnnotations()) {
                for (ann in paramAnns) {
                    collectAnnotation(ann, out = null, enumsOut = enums)
                }
            }
        }
    }

    private fun collectAnnotations(
        attr: Optional<RuntimeVisibleAnnotationsAttribute>,
        out: MutableCollection<String>?,
        enumsOut: MutableCollection<String>? = null,
    ) {
        attr.ifPresent { visible ->
            for (ann in visible.annotations()) {
                collectAnnotation(ann, out, enumsOut)
            }
        }
    }

    private fun collectAnnotation(
        ann: Annotation,
        out: MutableCollection<String>?,
        enumsOut: MutableCollection<String>? = null,
    ) {
        if (out != null) {
            addClassDesc(ann.classSymbol(), out)
        }
        for (el in ann.elements()) {
            collectAnnotationValue(el.value(), out, enumsOut)
        }
    }

    private fun collectAnnotationValue(
        value: AnnotationValue,
        out: MutableCollection<String>?,
        enumsOut: MutableCollection<String>? = null,
    ) {
        when (value) {
            is AnnotationValue.OfClass -> if (out != null) addClassDesc(value.classSymbol(), out)
            is AnnotationValue.OfEnum -> {
                if (out != null) addClassDesc(value.classSymbol(), out)
                if (enumsOut != null) addClassDesc(value.classSymbol(), enumsOut)
            }
            is AnnotationValue.OfAnnotation -> collectAnnotation(value.annotation(), out, enumsOut)
            is AnnotationValue.OfArray ->
                for (item in value.values()) {
                    collectAnnotationValue(item, out, enumsOut)
                }
            else -> Unit
        }
    }

    fun collectAnnotationProxyTuples(
        reachableClasses: Set<String>,
        hierarchy: HierarchyIndex,
    ): Set<List<String>> {
        val includeSynthesized = SYNTHESIZED_ANNOTATION in reachableClasses
        val tuples = LinkedHashSet<List<String>>()
        for (cls in reachableClasses) {
            val model = hierarchy.modelOf(cls) ?: continue
            if ((model.flags().flagsMask() and ClassFile.ACC_ANNOTATION) != 0) {
                tuples.add(listOf(cls))
                if (includeSynthesized) {
                    tuples.add(listOf(cls, SYNTHESIZED_ANNOTATION).sorted())
                }
            }
        }
        return tuples
    }

    private fun addClassDesc(
        desc: ClassDesc,
        out: MutableCollection<String>,
    ) {
        if (!desc.isPrimitive) {
            stripArrayComponent(desc.descriptorString())?.let(out::add)
        }
    }
}
