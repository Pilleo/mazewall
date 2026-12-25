package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathDirSealer
import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.FatJarUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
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

class QuarkusAndMicronautAdaptersTest {
    @Test
    fun `auto-discovers Quarkus adapter for FAT_JAR and CLASSPATH_DIR with major-52 Gizmo bean`(
        @TempDir tmp: Path,
    ) {
        val jarPath = buildQuarkusFatJar(tmp.resolve("quarkus-app.jar"))
        val universe = FatJarUniverse.open(jarPath)
        val result = SbobGenerator.analyze(universe, GeneratorOptions())

        assertEquals("quarkus-app", result.baseProfile.metadata.name)
        assertEquals("quarkus", result.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in result.jvmProfile.processEffects.required)
        assertTrue(result.classesAllow.contains("com/acme/quarkus/GreetingResource_Bean"))

        val appRoot = tmp.resolve("quarkus-dist")
        val classes = Files.createDirectories(appRoot.resolve("classes"))
        Files.createDirectories(classes.resolve("io/quarkus/runner"))
        Files.createDirectories(classes.resolve("com/acme/quarkus"))
        Files.write(classes.resolve("io/quarkus/runner/GeneratedMain.class"), buildQuarkusMain())
        Files.write(classes.resolve("com/acme/quarkus/GreetingResource_Bean.class"), buildFsReadClass("com.acme.quarkus.GreetingResource_Bean", 52))
        val sealedDir = tmp.resolve("quarkus-sealed")
        val dirRes =
            ClasspathDirSealer.sealClasspathDir(
                appRoot = appRoot,
                outputDir = sealedDir,
                options = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR),
            )
        assertEquals("quarkus", dirRes.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in dirRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `auto-discovers Micronaut adapter for directory and flat descriptors and fails closed without Main-Class`(
        @TempDir tmp: Path,
    ) {
        val okJar = buildMicronautJar(tmp.resolve("micronaut-app.jar"), includeMainClass = true)
        val result = SbobGenerator.analyze(FatJarUniverse.open(okJar), GeneratorOptions())

        assertEquals("micronaut-app", result.baseProfile.metadata.name)
        assertEquals("micronaut", result.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in result.jvmProfile.processEffects.required)
        assertTrue(result.classesAllow.contains("com/acme/mn/\$HelloController\$Definition"))
        assertTrue(result.classesAllow.contains("com/acme/mn/AotConfigurer"))

        val badJar = buildMicronautJar(tmp.resolve("micronaut-bad.jar"), includeMainClass = false)
        val ex =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(badJar), GeneratorOptions())
            }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, ex.exitCode)
        assertEquals(PackagingLayout.CLASSPATH_DIR, ExplodedAotUniverse.openClasspathDir(tmp).packagingLayout)
    }

    private fun buildQuarkusFatJar(target: Path): Path {
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: io.quarkus.runner.GeneratedMain\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("io/quarkus/runner/GeneratedMain.class"))
            jos.write(buildQuarkusMain())
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/quarkus/GreetingResource_Bean.class"))
            jos.write(buildFsReadClass("com.acme.quarkus.GreetingResource_Bean", 52))
            jos.closeEntry()
        }
        return target
    }

    private fun buildMicronautJar(
        target: Path,
        includeMainClass: Boolean,
    ): Path {
        val manifest =
            if (includeMainClass) {
                "Manifest-Version: 1.0\nMain-Class: com.acme.mn.Application\n\n"
            } else {
                "Manifest-Version: 1.0\n\n"
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest.toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/Application.class"))
            jos.write(buildQuarkusMain("com.acme.mn.Application"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition.class"))
            jos.write(buildFsReadClass("com.acme.mn.\$HelloController\$Definition", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/AotConfigurer.class"))
            jos.write(buildEmptyClass("com.acme.mn.AotConfigurer"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference/com.acme.mn.\$HelloController\$Definition"))
            jos.write(ByteArray(0))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/services/io.micronaut.context.ApplicationContextConfigurer"))
            jos.write("com.acme.mn.AotConfigurer\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return target
    }

    private fun buildQuarkusMain(name: String = "io.quarkus.runner.GeneratedMain"): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.return_()
            }
        }

    private fun buildEmptyClass(name: String): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ClassDesc.of("java.lang.Object"), "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }

    private fun buildFsReadClass(
        name: String,
        major: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(major, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("read", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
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
        }

    @Test
    fun `discovers Micronaut Exec companions BeanConfiguration and Helidon service registry adapters`(
        @TempDir tmp: Path,
    ) {
        val mnJar = tmp.resolve("micronaut-exec.jar")
        JarOutputStream(Files.newOutputStream(mnJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.mn.Application\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/Application.class"))
            jos.write(buildQuarkusMain("com.acme.mn.Application"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/HelloController.class"))
            jos.write(buildEmptyClass("com.acme.mn.HelloController"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition.class"))
            jos.write(buildEmptyClass("com.acme.mn.\$HelloController\$Definition"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition\$Exec.class"))
            jos.write(buildFsReadClass("com.acme.mn.\$HelloController\$Definition\$Exec", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$BeanConfiguration.class"))
            jos.write(buildEmptyClass("com.acme.mn.\$BeanConfiguration"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference/com.acme.mn.\$HelloController\$Definition"))
            jos.write(ByteArray(0))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanConfiguration/com.acme.mn.\$BeanConfiguration"))
            jos.write(ByteArray(0))
            jos.closeEntry()
        }
        val mnRes = SbobGenerator.analyze(FatJarUniverse.open(mnJar), GeneratorOptions())
        assertEquals("micronaut", mnRes.jvmProfile.subject.frameworkMetadata["framework"])
        val mnAllowed = mnRes.classesAllow.lines().toSet()
        assertTrue("com/acme/mn/HelloController" in mnAllowed)
        assertTrue("com/acme/mn/\$HelloController\$Definition\$Exec" in mnAllowed)
        assertTrue("com/acme/mn/\$BeanConfiguration" in mnAllowed)

        val helidonJar = tmp.resolve("helidon-app.jar")
        JarOutputStream(Files.newOutputStream(helidonJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.helidon.Main\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/helidon/Main.class"))
            jos.write(buildQuarkusMain("com.acme.helidon.Main"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/helidon/Greeting__ServiceDescriptor.class"))
            jos.write(buildFsReadClass("com.acme.helidon.Greeting__ServiceDescriptor", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/helidon/service-registry.json"))
            jos.write("[]".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val helidonRes = SbobGenerator.analyze(FatJarUniverse.open(helidonJar), GeneratorOptions())
        assertEquals("helidon-app", helidonRes.baseProfile.metadata.name)
        assertEquals("helidon", helidonRes.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in helidonRes.jvmProfile.processEffects.required)
        assertTrue("com/acme/helidon/Greeting__ServiceDescriptor" in helidonRes.classesAllow.lines())
    }
}
