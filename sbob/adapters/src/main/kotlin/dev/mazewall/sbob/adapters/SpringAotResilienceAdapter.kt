package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ProxyModeHint
import dev.mazewall.sbob.core.SbobResilienceAdapter
import java.lang.classfile.Annotation
import java.lang.classfile.Attributes
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * `ServiceLoader`-registered [SbobResilienceAdapter] for Spring Boot AOT applications.
 *
 * Identifies proxy-managed bean classes for the advisory [dev.mazewall.sbob.core.ResilienceInventory]
 * while filtering Spring AOT synthetic glue and excluding `@Configuration` classes unless they
 * declare method-level `@Transactional`.
 */
public class SpringAotResilienceAdapter : SbobResilienceAdapter {
    override val id: String = ADAPTER_ID

    override fun proxyManagedBeanClasses(parsedClasses: Map<String, ClassModel>): Set<String> {
        val result = sortedSetOf<String>()
        for ((internalName, model) in parsedClasses) {
            if (isSyntheticGlueClass(internalName)) continue
            val classAnnotations = collectAnnotations(model)
            val isConfiguration = hasAnyAnnotation(classAnnotations, CONFIGURATION_DESCRIPTORS)
            val hasMethodTx = model.methods().any { hasAnyAnnotation(collectAnnotations(it), TRANSACTIONAL_DESCRIPTORS) }
            if (isConfiguration && !hasMethodTx) continue

            val hasClassTx = hasAnyAnnotation(classAnnotations, TRANSACTIONAL_DESCRIPTORS)
            val hasStereotype = hasAnyAnnotation(classAnnotations, STEREOTYPE_DESCRIPTORS)
            if (hasClassTx || hasMethodTx || hasStereotype) {
                result.add(internalName)
            }
        }
        return result
    }

    override fun aopProxyMode(parsedClasses: Map<String, ClassModel>): ProxyModeHint = ProxyModeHint.CGLIB_OR_UNKNOWN

    internal fun isSyntheticGlueClass(internalName: String): Boolean {
        val simpleName = internalName.substringAfterLast('/')
        return syntheticGlueSuffixes.any { simpleName.endsWith(it) } ||
            simpleName.contains(SPRING_CGLIB_MARKER) ||
            aotAccessorRegex.matches(simpleName)
    }

    private fun hasAnyAnnotation(
        annotations: List<Annotation>,
        descriptors: Set<String>,
    ): Boolean = annotations.any { it.className().stringValue() in descriptors }

    private fun collectAnnotations(model: ClassModel): List<Annotation> =
        buildList {
            model.findAttribute(Attributes.runtimeVisibleAnnotations()).ifPresent { addAll(it.annotations()) }
            model.findAttribute(Attributes.runtimeInvisibleAnnotations()).ifPresent { addAll(it.annotations()) }
        }

    private fun collectAnnotations(method: MethodModel): List<Annotation> =
        buildList {
            method.findAttribute(Attributes.runtimeVisibleAnnotations()).ifPresent { addAll(it.annotations()) }
            method.findAttribute(Attributes.runtimeInvisibleAnnotations()).ifPresent { addAll(it.annotations()) }
        }

    public companion object {
        public const val ADAPTER_ID: String = "spring-aot"
        private const val SPRING_CGLIB_MARKER = "\$\$SpringCGLIB\$\$"

        private val syntheticGlueSuffixes: List<String> =
            listOf(
                "__BeanDefinitions",
                "__Autowiring",
                "__BeanFactoryRegistrations",
                "__ApplicationContextInitializer",
            )

        private val aotAccessorRegex: Regex = Regex(""".+__(?:Accessor|Instantiator)_[A-Za-z0-9]+(?:\$[A-Za-z0-9_]+)?$""")

        private val TRANSACTIONAL_DESCRIPTORS: Set<String> =
            setOf(
                "Lorg/springframework/transaction/annotation/Transactional;",
                "Ljakarta/transaction/Transactional;",
                "Ljavax/transaction/Transactional;",
            )

        private val STEREOTYPE_DESCRIPTORS: Set<String> =
            setOf(
                "Lorg/springframework/stereotype/Service;",
                "Lorg/springframework/stereotype/Repository;",
                "Lorg/springframework/stereotype/Component;",
                "Lorg/springframework/stereotype/Controller;",
                "Lorg/springframework/web/bind/annotation/RestController;",
            )

        private val CONFIGURATION_DESCRIPTORS: Set<String> =
            setOf(
                "Lorg/springframework/context/annotation/Configuration;",
            )
    }
}
