package io.mazewall.sbob.core

import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobIoSurfaceAndEnvContractTest {
    @Test
    fun `scans env vars system properties preview minor version native access and emits explain X-Ray`(
        @TempDir tmp: Path,
    ) {
        val jarPath = buildXrayJar(tmp.resolve("xray-app.jar"))
        val universe = FatJarUniverse.open(jarPath)
        val options =
            GeneratorOptions(
                waivers =
                    SbobWaivers(
                        waivers =
                            listOf(
                                SbobWaivers.WaiverEntry(
                                    id = "W-XRAY-NATIVE",
                                    caller = "com/acme/xray/XrayApp#nativePing()V",
                                    escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                                    declaredEffects = setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                                    justification = "Synthetic native probe for App X-Ray test",
                                ),
                            ),
                    ),
            )
        val result = SbobGenerator.analyze(universe, options)

        assertEquals("1.7.0", result.jvmProfile.schemaVersion)
        val env = result.jvmProfile.environmentContract
        assertTrue("DB_HOST" in env.appEnvVars)
        assertTrue(env.readsFullEnvironmentMap)
        assertTrue("app.mode" in env.appSystemProperties)
        assertTrue("app.debug" in env.appSystemProperties)

        val inv = result.jvmProfile.runtimeInvariants
        assertEquals(69, inv.minClassfileMajor)
        assertEquals(69, inv.maxClassfileMajor)
        assertTrue(inv.requiresPreviewFeatures)
        assertTrue(inv.requiresNativeAccess)
        assertFalse(inv.forbidImplicitJvmEnvOptions)

        val explain = SbobGenerator.explain(universe, options)
        assertTrue(
            explain.ioSurface.environmentReads.any {
                it.key == "DB_HOST" && it.callerMethods.any { c -> c.contains("com/acme/xray/XrayApp#main") }
            },
        )
        val text = explain.toText()
        assertTrue(text.contains("Static I/O & Runtime Surface (App X-Ray)"))
        assertTrue(text.contains("DB_HOST"))
        assertTrue(text.contains("app.mode"))
        assertTrue(text.contains("app.debug"))
        val json = explain.toJson()
        assertTrue(json.contains("\"ioSurface\""))
        assertTrue(json.contains("\"DB_HOST\""))
        assertTrue(json.contains("\"requiresPreviewFeatures\": true"))
        assertTrue(json.contains("\"requiresNativeAccess\": true"))
    }

    private fun buildXrayJar(target: Path): Path {
        val appBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.xray.XrayApp")) { cb ->
                cb.withVersion(69, 0xFFFF)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code
                        .ldc(code.constantPool().stringEntry("DB_HOST"))
                        .invokestatic(ClassDesc.of("java.lang.System"), "getenv", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"))
                        .pop()
                        .invokestatic(ClassDesc.of("java.lang.System"), "getenv", MethodTypeDesc.ofDescriptor("()Ljava/util/Map;"))
                        .pop()
                        .ldc(code.constantPool().stringEntry("app.mode"))
                        .ldc(code.constantPool().stringEntry("prod"))
                        .invokestatic(
                            ClassDesc.of("java.lang.System"),
                            "getProperty",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                        ).pop()
                        .ldc(code.constantPool().stringEntry("app.debug"))
                        .invokestatic(ClassDesc.of("java.lang.Boolean"), "getBoolean", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Z"))
                        .pop()
                        .invokestatic(ClassDesc.of("com.acme.xray.XrayApp"), "nativePing", MethodTypeDesc.ofDescriptor("()V"))
                        .return_()
                }
                cb.withMethod(
                    "nativePing",
                    MethodTypeDesc.ofDescriptor("()V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_NATIVE,
                ) {}
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.xray.XrayApp\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/xray/XrayApp.class"))
            jos.write(appBytes)
            jos.closeEntry()
        }
        return target
    }
}
