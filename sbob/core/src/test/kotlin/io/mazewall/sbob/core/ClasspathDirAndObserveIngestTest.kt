package io.mazewall.sbob.core

import io.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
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

class ClasspathDirAndObserveIngestTest {
    @Test
    fun `seals CLASSPATH_DIR distribution and folds observe report missing classes and proxy tuples`(
        @TempDir tmp: Path,
    ) {
        val distDir = tmp.resolve("dist")
        val classesDir = Files.createDirectories(distDir.resolve("classes/com/acme/dist"))
        val libDir = Files.createDirectories(distDir.resolve("lib"))
        val metaDir = Files.createDirectories(distDir.resolve("classes/META-INF"))
        Files.writeString(
            metaDir.resolve("MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.dist.DistApp\n\n",
            StandardCharsets.UTF_8,
        )
        Files.write(classesDir.resolve("DistApp.class"), buildDistAppClass())
        Files.write(classesDir.resolve("ObservedBean.class"), buildEmptyPublicClass("com.acme.dist.ObservedBean"))
        buildHelperJar(libDir.resolve("helper-1.0.0.jar"))

        val observeReport = tmp.resolve("observe-report.json")
        Files.writeString(
            observeReport,
            """
            {
              "mode": "observe",
              "missingClasses": ["com.acme.dist.ObservedBean"],
              "missingProxyTuples": [["com.acme.dist.ApiContract", "java.io.Serializable"]]
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val sealedOut = tmp.resolve("dist-sealed")
        val result =
            ClasspathDirSealer.sealClasspathDir(
                appRoot = distDir,
                outputDir = sealedOut,
                options =
                    GeneratorOptions(
                        packagingLayout = PackagingLayout.CLASSPATH_DIR,
                        observeReports = listOf(observeReport),
                    ),
            )
        assertEquals(listOf(PackagingLayout.CLASSPATH_DIR), result.jvmProfile.runtimeInvariants.allowedPackagingLayouts)
        val bundle = SealVerifier.loadVerifiedClasspathDir(sealedOut)
        assertEquals(PackagingLayout.CLASSPATH_DIR, bundle.layout)
        assertTrue("com/acme/dist/ObservedBean" in bundle.allowedClasses)
        assertTrue(listOf("com/acme/dist/ApiContract", "java/io/Serializable") in bundle.allowedProxyTuples)
        assertEquals(bundle.sealManifest, SealVerifier.verifyClasspathDir(sealedOut))

        val missingEx =
            org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
                SealVerifier.loadVerifiedClasspathDir(tmp.resolve("missing-dir"))
            }
        assertEquals(io.mazewall.sbob.schema.ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, missingEx.exitCode)
        val roEx =
            org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
                SealVerifier.loadVerifiedClasspathDir(sealedOut, requireReadOnlyMount = true)
            }
        assertEquals(io.mazewall.sbob.schema.ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, roEx.exitCode)

        // In-place re-sealing must clean stale META-INF/sbob files (e.g., old .sigstore.json)
        val staleSig = sealedOut.resolve("META-INF/sbob/stale.sigstore.json")
        Files.writeString(staleSig, "{}", StandardCharsets.UTF_8)
        ClasspathDirSealer.sealClasspathDir(
            appRoot = sealedOut,
            outputDir = sealedOut,
            options = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR, observeReports = listOf(observeReport)),
        )
        assertTrue(Files.notExists(staleSig))
        assertEquals(PackagingLayout.CLASSPATH_DIR, SealVerifier.loadVerifiedClasspathDir(sealedOut).layout)

        // Distinct symlinked outputDir and overlapping nested outputDir must be rejected
        val symlinkOut = tmp.resolve("dist-symlink-out")
        Files.createSymbolicLink(symlinkOut, sealedOut)
        val symOutEx =
            org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
                ClasspathDirSealer.sealClasspathDir(appRoot = distDir, outputDir = symlinkOut)
            }
        assertEquals(io.mazewall.sbob.schema.ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, symOutEx.exitCode)

        val nestedOutEx =
            org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
                ClasspathDirSealer.sealClasspathDir(appRoot = distDir, outputDir = distDir.resolve("nested-out"))
            }
        assertEquals(io.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, nestedOutEx.exitCode)
    }

    private fun buildDistAppClass(): ByteArray =
        ClassFile.of().build(ClassDesc.of("com.acme.dist.DistApp")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .invokestatic(ClassDesc.of("com.acme.helper.Helper"), "greet", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"))
                    .pop()
                    .return_()
            }
        }

    private fun buildEmptyPublicClass(name: String): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ClassDesc.of("java.lang.Object"), "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }

    private fun buildHelperJar(jarPath: Path) {
        val helperBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.helper.Helper")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("greet", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.ldc(code.constantPool().stringEntry("hello")).areturn()
                }
            }
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/helper/Helper.class"))
            jos.write(helperBytes)
            jos.closeEntry()
        }
    }

    @Test
    fun `partitions flat shaded FAT_JAR with appPackagePrefixes`(
        @TempDir tmp: Path,
    ) {
        val jarPath = tmp.resolve("shaded-app.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.app.Main\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/app/Main.class"))
            jos.write(buildDistAppClass("com.acme.app.Main", "org.thirdparty.lib.Dep"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("org/thirdparty/lib/Dep.class"))
            jos.write(buildHelperClass("org.thirdparty.lib.Dep"))
            jos.closeEntry()
        }
        val universe =
            (FatJarUniverse.open(jarPath) as SnapshotUniverse)
                .withAppPackagePrefixes(setOf("com.acme.app"))
        assertEquals(setOf("com/acme/app/Main"), universe.appClassNames)
        assertEquals(setOf("org/thirdparty/lib/Dep"), universe.libraryClassNames)
    }

    @Test
    fun `loads nested app quarkus lib main and lib boot JARs in CLASSPATH_DIR`(
        @TempDir tmp: Path,
    ) {
        val distDir = tmp.resolve("nested-dist")
        val appDir = Files.createDirectories(distDir.resolve("app"))
        val quarkusDir = Files.createDirectories(distDir.resolve("quarkus"))
        val libMainDir = Files.createDirectories(distDir.resolve("lib/main"))
        val libBootDir = Files.createDirectories(distDir.resolve("lib/boot"))

        writeSingleClassJar(
            distDir.resolve("quarkus-run.jar"),
            "io/quarkus/bootstrap/runner/QuarkusEntryPoint",
            manifest = "Manifest-Version: 1.0\nMain-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\n\n",
        )
        writeSingleClassJar(appDir.resolve("orders-app.jar"), "com/acme/nested/AppMain")
        writeSingleClassJar(quarkusDir.resolve("generated-bytecode.jar"), "io/quarkus/runner/GeneratedMain")
        writeSingleClassJar(libMainDir.resolve("dep-main-1.0.0.jar"), "org/demo/main/MainDep")
        writeSingleClassJar(libBootDir.resolve("dep-boot-1.0.0.jar"), "org/demo/boot/BootDep")

        val universe = ExplodedAotUniverse.openClasspathDir(distDir)
        assertEquals("io.quarkus.bootstrap.runner.QuarkusEntryPoint", universe.mainAttributes["Main-Class"])
        assertTrue("com/acme/nested/AppMain" in universe.appClassNames)
        assertTrue("io/quarkus/runner/GeneratedMain" in universe.appClassNames)
        assertTrue("io/quarkus/bootstrap/runner/QuarkusEntryPoint" in universe.libraryClassNames)
        assertTrue("org/demo/main/MainDep" in universe.libraryClassNames)
        assertTrue("org/demo/boot/BootDep" in universe.libraryClassNames)
    }

    private fun buildDistAppClass(
        appClass: String,
        helperClass: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of(appClass)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .invokestatic(ClassDesc.of(helperClass), "greet", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"))
                    .pop()
                    .return_()
            }
        }

    private fun buildHelperClass(name: String): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("greet", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("hello")).areturn()
            }
        }

    private fun writeSingleClassJar(
        jarPath: Path,
        internalName: String,
        manifest: String? = null,
    ) {
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            if (manifest != null) {
                jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
                jos.write(manifest.toByteArray(StandardCharsets.UTF_8))
                jos.closeEntry()
            }
            jos.putNextEntry(JarEntry("$internalName.class"))
            jos.write(buildEmptyPublicClass(internalName.replace('/', '.')))
            jos.closeEntry()
        }
    }

    @Test
    fun `resolves implicit Logback encoder and layout default classes when class attribute is omitted`(
        @TempDir tmp: Path,
    ) {
        val jarPath = tmp.resolve("logback-implicit.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            jos.putNextEntry(JarEntry("logback.xml"))
            jos.write(
                """
                <configuration>
                  <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
                    <encoder><pattern>%msg%n</pattern></encoder>
                    <layout><pattern>%msg%n</pattern></layout>
                  </appender>
                </configuration>
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
            )
            jos.closeEntry()
        }
        val result =
            io.mazewall.sbob.core.internal.LoggingConfigAnalyzer
                .analyze(FatJarUniverse.open(jarPath))
        assertTrue("ch/qos/logback/core/ConsoleAppender" in result.referencedClassesInternal)
        assertTrue("ch/qos/logback/classic/encoder/PatternLayoutEncoder" in result.referencedClassesInternal)
        assertTrue("ch/qos/logback/classic/PatternLayout" in result.referencedClassesInternal)
    }
}
