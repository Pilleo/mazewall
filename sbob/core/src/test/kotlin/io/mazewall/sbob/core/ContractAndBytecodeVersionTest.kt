package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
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
    fun `rejects non-AOT Fat JAR with exit code 12 and spring aot disabled property with exit code 12`(
        @TempDir tmp: Path,
    ) {
        val noAotJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("no-aot.jar")) {
                includeAotInitializer = false
            }
        val ex1 = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(noAotJar))
        }
        assertEquals(ExitCode.ERR_MISSING_SPRING_AOT, ex1.exitCode)

        val disabledAotJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("disabled-aot.jar")) {
                resource("BOOT-INF/classes/spring.properties", "spring.aot.enabled=false\n")
            }
        val ex2 = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(disabledAotJar))
        }
        assertEquals(ExitCode.ERR_MISSING_SPRING_AOT, ex2.exitCode)
    }

    @Test
    fun `rejects PropertiesLauncher with exit code 17 and signed outer JAR with exit code 16`(
        @TempDir tmp: Path,
    ) {
        val propLauncherJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("props-launcher.jar")) {
                mainClass = "org.springframework.boot.loader.launch.PropertiesLauncher"
            }
        val exLauncher = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(propLauncherJar))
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
    fun `allows major 52 Spring AOT CGLIB classes and preserves STORED BOOT-INF classes directories when sealing`(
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

        val cglibJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cglib-aot.jar")) {
                appClass("com/acme/orders/OrderApplication\$\$SpringCGLIB\$\$0", majorVersion = 52)
                appClass("com/acme/orders/ItemEntity__Accessor_yksmwo", majorVersion = 52)
                appClass("com/acme/orders/ItemEntity__Instantiator_abc123", majorVersion = 52)
                appClass("org/hibernate/dialect/SpringDataJpaAotDialect", majorVersion = 52) { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/springframework/cglib/proxy/Factory"))
                }
            }
        val sealedJar = tmp.resolve("cglib-sealed.jar")
        val res = JarSealer.sealFatJar(cglibJar, sealedJar)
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
                val mappingAnn =
                    SyntheticSpringJarBuilder.annotation(
                        "org/springframework/web/bind/annotation/GetMapping",
                        SyntheticSpringJarBuilder.stringArrayElement("value", "/orders"),
                    )
                SyntheticSpringJarBuilder.addVoidMethod(cb, "listOrders", "()V", visibleAnnotations = listOf(mappingAnn)) { code ->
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
                startClass = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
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
}
