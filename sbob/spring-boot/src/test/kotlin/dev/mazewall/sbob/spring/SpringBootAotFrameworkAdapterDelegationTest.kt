package dev.mazewall.sbob.spring

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.nio.charset.StandardCharsets

class SpringBootAotFrameworkAdapterDelegationTest {
    @Test
    fun `delegates adapter metadata and all SPI methods to sbob-adapters implementation`() {
        val adapter = SpringBootAotFrameworkAdapter()
        assertEquals("spring-boot-aot", adapter.id)
        assertEquals(SpringBootAotFrameworkAdapter.ADAPTER_ID, adapter.id)
        assertEquals(100, adapter.priority)
        assertEquals(SpringBootAotFrameworkAdapter.ADAPTER_PRIORITY, adapter.priority)

        val startClass = "com/acme/delegate/DemoApplication"
        val aotInit = "${startClass}__ApplicationContextInitializer"
        val startBytes = minimalClass(startClass)
        val aotBytes = minimalClass(aotInit)
        val universe =
            InMemoryUniverse(
                mainAttributes =
                    mapOf(
                        "Main-Class" to "org.springframework.boot.loader.launch.JarLauncher",
                        "Spring-Boot-Version" to "4.2.0",
                        "Start-Class" to startClass.replace('/', '.'),
                    ),
                classes = mapOf(startClass to startBytes, aotInit to aotBytes),
            )
        val options = GeneratorOptions()

        assertTrue(adapter.matches(universe, options))
        assertTrue(adapter.isFrameworkGeneratedAppClass(aotInit, 69, aotBytes))
        assertFalse(adapter.isFrameworkGeneratedAppClass(startClass, 69, startBytes))

        val entries =
            linkedMapOf(
                "META-INF/MANIFEST.MF" to
                    "Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\r\nSpring-Boot-Version: 4.2.0\r\n\r\n"
                        .toByteArray(StandardCharsets.UTF_8),
                "BOOT-INF/classes/$startClass.class" to startBytes,
            )
        adapter.preparePreSealEntries(entries, options)
        assertTrue(entries.containsKey("BOOT-INF/classes/spring.properties"))

        val contribution = adapter.extract(universe, options)
        assertEquals(startClass, contribution.entryClassInternal)
        assertEquals("spring-boot-aot", contribution.frameworkMetadata["framework"])
        assertEquals("4.2.0", contribution.frameworkMetadata["frameworkVersion"])
    }

    private class InMemoryUniverse(
        override val mainAttributes: Map<String, String>,
        private val classes: Map<String, ByteArray>,
    ) : ClasspathUniverse {
        override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
        override val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR
        override val jarName: String = "demo-delegate.jar"
        override val allClassNames: Set<String> = classes.keys
        override val appClassNames: Set<String> = classes.keys
        override val libraryClassNames: Set<String> = emptySet()
        override val loaderClassNames: Set<String> = emptySet()
        override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = emptyList()
        override val canonicalContentSha256: String = "0".repeat(64)
        override val unsealedArchiveSha256: String = "0".repeat(64)
        override val isSignedOuterJar: Boolean = false

        override fun findClassBytes(internalName: String): ByteArray? = classes[internalName]

        override fun readResource(path: String): ByteArray? = null

        override fun readAllResources(path: String): List<ByteArray> = emptyList()

        override fun listResources(prefix: String): List<String> = emptyList()

        override fun validateHygiene() = Unit
    }

    private fun minimalClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
        }
}
