package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.LibraryCapabilityResolver
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobLibraryManifest
import io.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.classfile.attribute.ModuleExportInfo
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.lang.constant.ModuleDesc
import java.lang.constant.PackageDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile

class LibrarySbobGeneratorTest {
    @Test
    fun `analyzes JPMS exported API excluding dead private exec seals library JAR diffs escalation and auto-resolves in consumer app`(
        @TempDir tmp: Path,
    ) {
        val libJar = buildLibraryJar(tmp.resolve("sample-lib-1.0.0.jar"), includeEnvToken = false)
        val sealedLibJar = tmp.resolve("sample-lib-1.0.0-sealed.jar")

        val manifest =
            LibrarySbobGenerator.sealLibraryJar(
                inputJar = libJar,
                outputJar = sealedLibJar,
                options = LibraryGeneratorOptions(module = "com.acme:sample-lib", version = "1.0.0"),
            )
        assertEquals("com.acme:sample-lib", manifest.module)
        assertEquals(listOf("com/acme/lib/api"), manifest.exportedPackages)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in manifest.ceilingEffects)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in manifest.ceilingEffects)
        assertTrue(manifest.entrypointEffects.any { it.method.contains("Reader#readFile") && JvmEffect.JVM_EFFECT_FS_READ in it.effects })

        ZipFile(sealedLibJar.toFile()).use { zip ->
            val embedded = zip.getEntry(SbobSealManifest.PATH_LIBRARY_YAML)
            assertTrue(embedded != null)
            val parsed = SbobLibraryManifest.fromYaml(zip.getInputStream(embedded).use { String(it.readAllBytes(), StandardCharsets.UTF_8) })
            assertEquals("com.acme:sample-lib", parsed.module)
        }

        val escalatedJar = buildLibraryJar(tmp.resolve("sample-lib-1.1.0.jar"), includeEnvToken = true)
        val escalatedManifest =
            LibrarySbobGenerator.analyzeLibraryJar(
                escalatedJar,
                LibraryGeneratorOptions(module = "com.acme:sample-lib", version = "1.1.0"),
            )
        val noDiff = LibrarySbobGenerator.diff(manifest, manifest)
        assertFalse(noDiff.hasEscalation)
        val diff = LibrarySbobGenerator.diff(manifest, escalatedManifest)
        assertTrue(diff.hasEscalation)
        assertEquals(listOf("LIB_SECRET_KEY"), diff.addedEnvVars)

        val consumerApp = buildConsumerAppJar(tmp.resolve("consumer-app.jar"), sealedLibJar)
        val consumerUniverse = FatJarUniverse.open(consumerApp)
        val resolved =
            LibraryCapabilityResolver.resolve(
                consumerUniverse,
                emptyList(),
                io.mazewall.sbob.schema
                    .LibraryCapabilityPolicy(),
            )
        assertEquals("embedded-library:com.acme:sample-lib:1.0.0", resolved.summaryIdForJar("sample-lib-1.0.0.jar"))
        val consumerResult = SbobGenerator.analyze(consumerUniverse, GeneratorOptions())
        assertTrue(
            consumerResult.jvmProfile.audit.appliedLibrarySummaries.any {
                it.id == "embedded-library:com.acme:sample-lib:1.0.0" && it.module == "com.acme:sample-lib"
            },
        )
    }

    private fun buildLibraryJar(
        target: Path,
        includeEnvToken: Boolean,
    ): Path {
        val moduleInfo =
            ClassFile.of().build(ClassDesc.of("module-info")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of("com.acme.sample.lib")) { mb ->
                        mb.exports(ModuleExportInfo.of(PackageDesc.of("com.acme.lib.api"), 0))
                    },
                )
            }
        val apiBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.lib.api.Reader")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("readFile", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    if (includeEnvToken) {
                        code
                            .ldc(code.constantPool().stringEntry("LIB_SECRET_KEY"))
                            .invokestatic(
                                ClassDesc.of("java.lang.System"),
                                "getenv",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                            ).pop()
                    }
                    code
                        .aload(0)
                        .iconst_0()
                        .anewarray(ClassDesc.of("java.lang.String"))
                        .invokestatic(
                            ClassDesc.of("java.nio.file.Path"),
                            "of",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                        ).invokestatic(
                            ClassDesc.of("java.nio.file.Files"),
                            "readAllBytes",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)[B"),
                        ).pop()
                        .return_()
                }
                cb.withMethodBody("deadExec", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC) { code ->
                    code
                        .invokestatic(
                            ClassDesc.of("java.lang.Runtime"),
                            "getRuntime",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;"),
                        ).ldc(code.constantPool().stringEntry("/bin/true"))
                        .invokevirtual(
                            ClassDesc.of("java.lang.Runtime"),
                            "exec",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
                        ).pop()
                        .return_()
                }
            }
        val internalBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.lib.internal.HiddenExec")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("boom", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .invokestatic(
                            ClassDesc.of("java.lang.Runtime"),
                            "getRuntime",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;"),
                        ).ldc(code.constantPool().stringEntry("/bin/sh"))
                        .invokevirtual(
                            ClassDesc.of("java.lang.Runtime"),
                            "exec",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
                        ).pop()
                        .return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("module-info.class"))
            jos.write(moduleInfo)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/lib/api/Reader.class"))
            jos.write(apiBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/lib/internal/HiddenExec.class"))
            jos.write(internalBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/maven/com.acme/sample-lib/pom.properties"))
            jos.write("groupId=com.acme\nartifactId=sample-lib\nversion=1.0.0\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return target
    }

    private fun buildConsumerAppJar(
        target: Path,
        nestedLibJar: Path,
    ): Path {
        val appBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.consumer.App")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .ldc(code.constantPool().stringEntry("/etc/hostname"))
                        .invokestatic(
                            ClassDesc.of("com.acme.lib.api.Reader"),
                            "readFile",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        ).return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.consumer.App\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/classes/com/acme/consumer/App.class"))
            jos.write(appBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/lib/sample-lib-1.0.0.jar"))
            jos.write(Files.readAllBytes(nestedLibJar))
            jos.closeEntry()
        }
        return target
    }
}
