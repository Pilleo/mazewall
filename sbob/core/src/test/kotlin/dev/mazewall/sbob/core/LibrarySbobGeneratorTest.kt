package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.LibraryCapabilityResolver
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.sbob.schema.SbobSealManifest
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
                dev.mazewall.sbob.schema
                    .LibraryCapabilityPolicy(),
            )
        assertEquals("embedded-library:com.acme:sample-lib:1.0.0", resolved.summaryIdForJar("sample-lib-1.0.0.jar"))
        val consumerResult = SbobGenerator.analyze(consumerUniverse, GeneratorOptions())
        assertTrue(
            consumerResult.jvmProfile.audit.appliedLibrarySummaries.any {
                it.id == "embedded-library:com.acme:sample-lib:1.0.0" && it.module == "com.acme:sample-lib"
            },
        )
        java.util.jar.JarInputStream(Files.newInputStream(sealedLibJar)).use { jis ->
            assertTrue(jis.manifest != null, "META-INF/MANIFEST.MF must be first entry for JarInputStream.getManifest()")
        }
    }

    @Test
    fun `diff detects steady state wildcard env native hash native access and entrypoint escalations and rejects expired waivers`(
        @TempDir tmp: Path,
    ) {
        val base =
            SbobLibraryManifest(
                module = "com.acme:diff-lib",
                version = "1.0.0",
                jarName = "diff-lib-1.0.0.jar",
                canonicalContentSha256 = "0".repeat(64),
                ceilingEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                bundledNativeLibraries =
                    listOf(
                        dev.mazewall.sbob.schema.SbobJvmProfile
                            .BundledLibrary("META-INF/native/liba.so", "a".repeat(64), "custom-jni"),
                    ),
                entrypointEffects =
                    listOf(
                        dev.mazewall.sbob.schema
                            .LibraryEntrypointEffects("com/acme/A#m()V", emptyList()),
                    ),
            )
        val cand =
            base.copy(
                version = "1.1.0",
                steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                environmentContract =
                    dev.mazewall.sbob.schema.SbobJvmProfile.EnvironmentContract(
                        hasUnresolvedEnvLookup = true,
                        readsFullSystemProperties = true,
                    ),
                requiresNativeAccess = true,
                bundledNativeLibraries =
                    listOf(
                        dev.mazewall.sbob.schema.SbobJvmProfile
                            .BundledLibrary("META-INF/native/liba.so", "b".repeat(64), "custom-jni"),
                    ),
                entrypointEffects =
                    listOf(
                        dev.mazewall.sbob.schema.LibraryEntrypointEffects(
                            "com/acme/A#m()V",
                            listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        ),
                    ),
            )
        val diff = LibrarySbobGenerator.diff(base, cand)
        assertTrue(diff.hasEscalation)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in diff.addedEffects)
        assertTrue("<wildcard:env>" in diff.addedEnvVars)
        assertTrue("<wildcard:full-sysprop-map>" in diff.addedEnvVars)
        assertTrue(diff.addedNativeLibraries.any { it.contains("@sha256:") })
        assertTrue("<requires-native-access>" in diff.addedNativeLibraries)
        assertTrue(diff.addedReflectiveEscapes.any { it.contains("ENTRYPOINT_EFFECT_ADDED:") })

        val libJar = buildLibraryJar(tmp.resolve("expired-waiver-lib-1.0.0.jar"), includeEnvToken = false)
        val expired =
            dev.mazewall.sbob.schema.SbobWaivers(
                waivers =
                    listOf(
                        dev.mazewall.sbob.schema.SbobWaivers.WaiverEntry(
                            id = "W-EXPIRED",
                            caller = "com/acme/lib/api/Reader#readFile(Ljava/lang/String;)V",
                            escapeKind = dev.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                            expiresOnUtc = "2020-01-01",
                            justification = "Expired waiver",
                        ),
                    ),
            )
        val ex =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                LibrarySbobGenerator.analyzeLibraryJar(libJar, LibraryGeneratorOptions(waivers = expired))
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_EXPIRED_WAIVER, ex.exitCode)
    }

    @Test
    fun `narrows embedded library summary to reached entrypoints while preserving clinit effects`(
        @TempDir tmp: Path,
    ) {
        val libJar = buildDualEffectLibraryJar(tmp.resolve("dual-lib-1.0.0.jar"))
        val sealedLib = tmp.resolve("dual-lib-1.0.0-sealed.jar")
        val libManifest =
            LibrarySbobGenerator.sealLibraryJar(
                inputJar = libJar,
                outputJar = sealedLib,
                options = LibraryGeneratorOptions(module = "com.acme:dual-lib", version = "1.0.0"),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in libManifest.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in libManifest.ceilingEffects)
        assertTrue(
            libManifest.entrypointEffects.any {
                it.method == "com/acme/dual/api/DualClient#<clinit>()V" && JvmEffect.JVM_EFFECT_FS_READ in it.effects
            },
            "Expected <clinit> FS_READ in ${libManifest.entrypointEffects}",
        )

        val consumerApp = buildDualConsumerJar(tmp.resolve("dual-consumer.jar"), sealedLib)
        val result = SbobGenerator.analyze(FatJarUniverse.open(consumerApp), GeneratorOptions())
        val applied =
            result.jvmProfile.audit.appliedLibrarySummaries
                .single { it.module == "com.acme:dual-lib" }
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ), applied.ceilingEffects)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ), applied.steadyStateEffects)
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in result.jvmProfile.processEffects.required)
    }

    private fun buildDualEffectLibraryJar(target: Path): Path {
        val moduleInfo =
            ClassFile.of().build(ClassDesc.of("module-info")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of("com.acme.dual.lib")) { mb ->
                        mb.exports(ModuleExportInfo.of(PackageDesc.of("com.acme.dual.api"), 0))
                    },
                )
            }
        val dualBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.dual.api.DualClient")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<clinit>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_STATIC) { code ->
                    code
                        .ldc(code.constantPool().stringEntry("/etc/hostname"))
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
                cb.withMethodBody("pureHelper", MethodTypeDesc.ofDescriptor("()I"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.bipush(42).ireturn()
                }
                cb.withMethodBody("callRemote", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .new_(ClassDesc.of("java.net.Socket"))
                        .dup()
                        .ldc(code.constantPool().stringEntry("127.0.0.1"))
                        .bipush(80)
                        .invokespecial(
                            ClassDesc.of("java.net.Socket"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;I)V"),
                        ).pop()
                        .return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("module-info.class"))
            jos.write(moduleInfo)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/dual/api/DualClient.class"))
            jos.write(dualBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/maven/com.acme/dual-lib/pom.properties"))
            jos.write("groupId=com.acme\nartifactId=dual-lib\nversion=1.0.0\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return target
    }

    private fun buildDualConsumerJar(
        target: Path,
        nestedLibJar: Path,
    ): Path {
        val appBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.consumer.DualApp")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .invokestatic(
                            ClassDesc.of("com.acme.dual.api.DualClient"),
                            "pureHelper",
                            MethodTypeDesc.ofDescriptor("()I"),
                        ).pop()
                        .return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.consumer.DualApp\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/classes/com/acme/consumer/DualApp.class"))
            jos.write(appBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/lib/dual-lib-1.0.0.jar"))
            jos.write(Files.readAllBytes(nestedLibJar))
            jos.closeEntry()
        }
        return target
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
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n\n".toByteArray(StandardCharsets.UTF_8))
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
