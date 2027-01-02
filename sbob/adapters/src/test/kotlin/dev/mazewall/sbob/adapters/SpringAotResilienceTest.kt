package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ProxyModeHint
import dev.mazewall.sbob.core.SbobResilienceAdapter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.Annotation
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.util.ServiceLoader

class SpringAotResilienceTest {
    @Test
    fun `service loader discovers SpringAotResilienceAdapter`() {
        val adapters = ServiceLoader.load(SbobResilienceAdapter::class.java).toList()
        val spring = adapters.firstOrNull { it.id == SpringAotResilienceAdapter.ADAPTER_ID }
        assertTrue(spring is SpringAotResilienceAdapter)
        assertEquals(ProxyModeHint.CGLIB_OR_UNKNOWN, spring!!.aopProxyMode(emptyMap()))
    }

    @Test
    fun `filters synthetic glue, includes stereotypes and tx, excludes plain configuration`() {
        val adapter = SpringAotResilienceAdapter()
        val models =
            mapOf(
                "com/acme/OrderService" to buildAnnotatedClass("com/acme/OrderService", "Lorg/springframework/stereotype/Service;"),
                "com/acme/OrderRepo" to buildAnnotatedClass("com/acme/OrderRepo", "Lorg/springframework/stereotype/Repository;"),
                "com/acme/PlainConfig" to buildAnnotatedClass("com/acme/PlainConfig", "Lorg/springframework/context/annotation/Configuration;"),
                "com/acme/TxConfig" to
                    buildAnnotatedClass(
                        "com/acme/TxConfig",
                        "Lorg/springframework/context/annotation/Configuration;",
                        methodAnnDesc = "Lorg/springframework/transaction/annotation/Transactional;",
                    ),
                "com/acme/TxOnly" to
                    buildAnnotatedClass(
                        "com/acme/TxOnly",
                        "Lorg/springframework/transaction/annotation/Transactional;",
                    ),
                "com/acme/PlainHelper" to buildAnnotatedClass("com/acme/PlainHelper", null),
                "com/acme/OrderService__BeanDefinitions" to
                    buildAnnotatedClass("com/acme/OrderService__BeanDefinitions", "Lorg/springframework/stereotype/Component;"),
                "com/acme/OrderService__Autowiring" to
                    buildAnnotatedClass("com/acme/OrderService__Autowiring", "Lorg/springframework/stereotype/Component;"),
                "com/acme/OrderService__BeanFactoryRegistrations" to
                    buildAnnotatedClass("com/acme/OrderService__BeanFactoryRegistrations", "Lorg/springframework/stereotype/Component;"),
                "com/acme/App__ApplicationContextInitializer" to
                    buildAnnotatedClass("com/acme/App__ApplicationContextInitializer", "Lorg/springframework/stereotype/Component;"),
                "com/acme/OrderService\$\$SpringCGLIB\$\$0" to
                    buildAnnotatedClass("com/acme/OrderService\$\$SpringCGLIB\$\$0", "Lorg/springframework/stereotype/Service;"),
                "com/acme/OrderService__Accessor_ab12cd" to
                    buildAnnotatedClass("com/acme/OrderService__Accessor_ab12cd", "Lorg/springframework/stereotype/Service;"),
                "com/acme/OrderService__Instantiator_ef34" to
                    buildAnnotatedClass("com/acme/OrderService__Instantiator_ef34", "Lorg/springframework/stereotype/Service;"),
            )

        val managed = adapter.proxyManagedBeanClasses(models)
        assertEquals(
            setOf(
                "com/acme/OrderRepo",
                "com/acme/OrderService",
                "com/acme/TxConfig",
                "com/acme/TxOnly",
            ),
            managed,
        )
        assertFalse("com/acme/PlainConfig" in managed)
        assertFalse("com/acme/PlainHelper" in managed)
        assertFalse("com/acme/OrderService__BeanDefinitions" in managed)
        assertFalse("com/acme/OrderService__Accessor_ab12cd" in managed)
    }

    private fun buildAnnotatedClass(
        internalName: String,
        classAnnDesc: String?,
        methodAnnDesc: String? = null,
    ): ClassModel {
        val bytes =
            ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                if (classAnnDesc != null) {
                    cb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(classAnnDesc))))
                }
                cb.withMethod("work", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
                    if (methodAnnDesc != null) {
                        mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(methodAnnDesc))))
                    }
                    mb.withCode { code -> code.return_() }
                }
            }
        return ClassFile.of().parse(bytes)
    }
}
