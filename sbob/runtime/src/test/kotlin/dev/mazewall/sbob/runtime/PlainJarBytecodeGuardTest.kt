package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class PlainJarBytecodeGuardTest {
    @Test
    fun `evaluates plain flat JVM JAR classes and proxies directly on APP_CLASSLOADER`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildPlainFlatJar(tmp.resolve("plain-app.jar"))
        val sealedJar = tmp.resolve("plain-app-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        assertEquals(PackagingLayout.FAT_JAR, bundle.layout)
        assertTrue(bundle.loaderClassDigests.isEmpty())
        assertTrue("com/acme/PlainApp" in bundle.allowedClasses)
        assertTrue(bundle.archiveRuntimeProperties.isEmpty())

        val guard = BytecodeGuardEngine(bundle)
        assertFalse(guard.hasNestedLoader())
        assertFalse(guard.isRecordedLoaderClass("com/acme/PlainApp"))

        val allowedDecision =
            guard.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "com/acme/PlainApp",
                    classfileBytes = ByteArray(1),
                ),
            )
        assertEquals(ClassLoadDecision.Allow, allowedDecision)

        val unlistedDecision =
            guard.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "com/evil/UnlistedGadget",
                    classfileBytes = ByteArray(1),
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, unlistedDecision)

        val unlistedProxyDecision =
            guard.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "jdk/proxy1/\$Proxy99",
                    classfileBytes = ByteArray(1),
                    proxyInterfaces = listOf("com/evil/EvilInterface"),
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, unlistedProxyDecision)

        val allowedProxyBundle =
            bundle.copy(allowedProxyTuples = setOf(listOf("com/acme/Service")))
        val proxyGuard = BytecodeGuardEngine(allowedProxyBundle)
        val allowedProxyDecision =
            proxyGuard.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "jdk/proxy1/\$Proxy1",
                    classfileBytes = ByteArray(1),
                    proxyInterfaces = listOf("com/acme/Service"),
                ),
            )
        assertEquals(ClassLoadDecision.Allow, allowedProxyDecision)
    }

    private fun buildPlainFlatJar(dest: Path): Path {
        val cf = ClassFile.of()
        val appBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/PlainApp")) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                    code.return_()
                }
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: com.acme.PlainApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/PlainApp.class"))
            jos.write(appBytes)
            jos.closeEntry()
        }
        return dest
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
