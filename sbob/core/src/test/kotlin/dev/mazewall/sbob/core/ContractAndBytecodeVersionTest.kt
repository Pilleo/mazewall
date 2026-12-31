package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class ContractAndBytecodeVersionTest {
    @Test
    fun `analyzes and seals plain flat Java 25 JAR without adapter or BOOT-INF`(
        @TempDir tmp: Path,
    ) {
        val plainJar = SyntheticSpringJarBuilder.buildPlainJar(tmp.resolve("plain-app.jar"), mainClass = "com.acme.PlainApp")
        val sealedJar = tmp.resolve("plain-app-sealed.jar")

        val analysis = SbobGenerator.analyze(FatJarUniverse.open(plainJar))
        assertTrue("com/acme/PlainApp" in analysis.callGraph.reachableClasses)
        assertTrue(analysis.loaderSha256.isEmpty())

        JarSealer.sealFatJar(plainJar, sealedJar)
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertTrue(verified.loaderClassDigests.isEmpty())
        assertTrue("com/acme/PlainApp" in verified.allowedClasses)
        assertTrue(verified.archiveRuntimeProperties.isEmpty())
    }

    @Test
    fun `rejects missing Main-Class and adapter contract or launcher failures with exit codes 12 and 17`(
        @TempDir tmp: Path,
    ) {
        val noMainJar = SyntheticSpringJarBuilder.buildPlainJar(tmp.resolve("no-main.jar"), mainClass = null)
        val exNoMain = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(noMainJar))
        }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exNoMain.exitCode)

        val nestedJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("contract.jar")) {}
        val missingContractAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "missing-contract",
                extractFn = { _, _ ->
                    throw SbobFailureException(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, "Missing adapter entrypoint contract")
                },
            )
        val ex1 = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(nestedJar),
                GeneratorOptions(frameworkAdapters = listOf(missingContractAdapter)),
            )
        }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, ex1.exitCode)

        val unsupportedLauncherAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "bad-launcher",
                extractFn = { _, _ ->
                    throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_LAUNCHER, "External launcher rejected")
                },
            )
        val exLauncher = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(nestedJar),
                GeneratorOptions(frameworkAdapters = listOf(unsupportedLauncherAdapter)),
            )
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_LAUNCHER, exLauncher.exitCode)

        val signedJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("signed.jar")) {
                resource("META-INF/SIG.SF", "Signature-Version: 1.0\n")
            }
        val exSigned = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(signedJar))
        }
        assertEquals(ExitCode.ERR_SIGNED_JAR_UNSUPPORTED, exSigned.exitCode)
    }

    @Test
    fun `enforces split classfile gate rejecting Java 17 in BOOT-INF classes while allowing Java 8 in lib`(
        @TempDir tmp: Path,
    ) {
        val legacyAppJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("java17-app.jar")) {
                appClass("com/acme/orders/LegacyService", majorVersion = 61)
            }
        val exApp = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(legacyAppJar))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION, exApp.exitCode)

        val mixedValidJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("java8-lib.jar")) {
                appClass("com/acme/orders/OrderController", majorVersion = 65)
                libClass("legacy-driver-1.0.jar", "org/legacy/JdbcHelper", majorVersion = 52)
            }
        val result = SbobGenerator.analyze(FatJarUniverse.open(mixedValidJar))
        assertTrue("com/acme/orders/OrderApplication" in result.callGraph.reachableClasses)
    }

    @Test
    fun `allows major 52 adapter-generated classes and preserves STORED BOOT-INF classes directories when sealing`(
        @TempDir tmp: Path,
    ) {
        val authoredLegacy =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("authored-legacy.jar")) {
                appClass("com/acme/orders/AuthoredLegacyBean", majorVersion = 52)
            }
        val exLegacy = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(authoredLegacy))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION, exLegacy.exitCode)

        val generatedAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "generated-major52",
                generatedClassFn = { internalName, major, _ ->
                    major == 52 && ("__Generated" in internalName || internalName.endsWith("GeneratedProxy"))
                },
            )
        val genJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("generated-aot.jar")) {
                appClass("com/acme/orders/OrderApplication__Generated", majorVersion = 52)
                appClass("com/acme/orders/ItemEntityGeneratedProxy", majorVersion = 52)
            }
        val sealedJar = tmp.resolve("generated-sealed.jar")
        val res = JarSealer.sealFatJar(genJar, sealedJar, GeneratorOptions(frameworkAdapters = listOf(generatedAdapter)))
        assertTrue("com/acme/orders/OrderApplication" in res.callGraph.reachableClasses)

        ZipFile(sealedJar.toFile()).use { zip ->
            val bootInfClasses = zip.getEntry("BOOT-INF/classes/")
            assertNotNull(bootInfClasses, "Sealed Fat JAR must preserve BOOT-INF/classes/ directory entry for JarUrlClassLoader")
            assertTrue(checkNotNull(bootInfClasses).isDirectory)
            assertEquals(ZipEntry.STORED, bootInfClasses.method)
            assertEquals(0L, bootInfClasses.size)
            assertNotNull(zip.getEntry("META-INF/sbob/"))
        }
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertTrue("com/acme/orders/OrderApplication" in verified.allowedClasses)
    }

    @Test
    fun `ExplodedAotUniverse Path A matches FatJarUniverse process effects and scoped entrypoints`(
        @TempDir tmp: Path,
    ) {
        val configureSpec: SyntheticSpringJarBuilder.Spec.() -> Unit = {
            val ctrl = "com/acme/orders/OrderController"
            appClass(ctrl, majorVersion = 69) { cb ->
                val scopeAnn = SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope")
                SyntheticSpringJarBuilder.addVoidMethod(cb, "listOrders", "()V", invisibleAnnotations = listOf(scopeAnn)) { code ->
                    SyntheticSpringJarBuilder.ldcString(code, "/etc/hostname")
                    code.iconst_0()
                    code.anewarray(ClassDesc.ofInternalName("java/lang/String"))
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/nio/file/Path"),
                        "of",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                    )
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/nio/file/Files"),
                        "readString",
                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    )
                    code.pop()
                    code.return_()
                }
            }
        }
        val fatJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("orders.jar"), configureSpec)
        val (classesDir, depJars) =
            SyntheticSpringJarBuilder.buildExplodedPreNative(tmp.resolve("exploded-classes"), tmp.resolve("libs"), configureSpec)

        val fatResult = SbobGenerator.analyze(FatJarUniverse.open(fatJar))
        val nativeUniverse =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = depJars,
                entryClass = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
            )
        val pathAResult =
            SbobGenerator.analyze(
                nativeUniverse,
                GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY, nativeBinaryPath = "/app/orders"),
            )

        assertEquals(RuntimeKind.GRAALVM_NATIVE, pathAResult.jvmProfile.runtimeKind)
        assertEquals(fatResult.processEffects, pathAResult.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in pathAResult.processEffects)
        assertEquals(fatResult.jvmProfile.scopedEntrypoints.map { it.id }, pathAResult.jvmProfile.scopedEntrypoints.map { it.id })
    }

    @Test
    fun `ContractValidator trims entryClass, validates loaderClassNames, and fails closed on missing class bytes`(
        @TempDir tmp: Path,
    ) {
        val plainJar = SyntheticSpringJarBuilder.buildPlainJar(tmp.resolve("trim-app.jar"), mainClass = "com.acme.PlainApp")
        val trimmed = SbobGenerator.analyze(FatJarUniverse.open(plainJar), GeneratorOptions(entryClass = "  com.acme.PlainApp  "))
        assertTrue("com/acme/PlainApp" in trimmed.callGraph.reachableClasses)

        val base = FatJarUniverse.open(plainJar)
        val missingLoaderUniverse =
            object : ClasspathUniverse by base {
                override val loaderClassNames: Set<String> = setOf("com/acme/MissingLoader")
            }
        val missingLoaderEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(missingLoaderUniverse)
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION, missingLoaderEx.exitCode)

        val badLoaderMajorUniverse =
            object : ClasspathUniverse by base {
                override val loaderClassNames: Set<String> = setOf("com/acme/LegacyLoader")

                override fun findClassBytes(internalName: String): ByteArray? =
                    if (internalName == "com/acme/LegacyLoader") {
                        byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 44)
                    } else {
                        base.findClassBytes(internalName)
                    }
            }
        val badLoaderEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(badLoaderMajorUniverse)
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION, badLoaderEx.exitCode)
    }
}
