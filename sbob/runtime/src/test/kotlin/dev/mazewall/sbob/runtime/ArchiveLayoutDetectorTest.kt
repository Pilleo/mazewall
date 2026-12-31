package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class ArchiveLayoutDetectorTest {
    @Test
    fun `detects single multi-entry and wildcard CLASSPATH_DIR and enforces symlink and escape checks`(
        @TempDir tmp: Path,
    ) {
        val distDir = tmp.resolve("dist")
        val classesDir = Files.createDirectories(distDir.resolve("classes/com/acme/dist"))
        val resourcesDir = Files.createDirectories(distDir.resolve("resources"))
        val libDir = Files.createDirectories(distDir.resolve("lib"))
        val metaDir = Files.createDirectories(distDir.resolve("classes/META-INF"))
        Files.writeString(
            metaDir.resolve("MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.dist.Main\n\n",
            StandardCharsets.UTF_8,
        )
        Files.write(classesDir.resolve("Main.class"), buildMainClass())
        Files.writeString(resourcesDir.resolve("app.txt"), "ok", StandardCharsets.UTF_8)
        buildEmptyJar(libDir.resolve("dep.jar"))

        val sealed = tmp.resolve("dist-sealed")
        ClasspathDirSealer.sealClasspathDir(
            appRoot = distDir,
            outputDir = sealed,
            options = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR),
        )

        val (singleLayout, singleRoot) = ArchiveLayoutDetector.detectFromPath(sealed)
        assertEquals(PackagingLayout.CLASSPATH_DIR, singleLayout)
        assertEquals(sealed.toAbsolutePath().normalize(), singleRoot)

        val jibCp =
            listOf(
                sealed.resolve("resources").toString(),
                sealed.resolve("classes").toString(),
                "${sealed.resolve("lib")}/*",
            ).joinToString(File.pathSeparator)
        val (multiLayout, multiRoot) = ArchiveLayoutDetector.detectFromClasspath(jibCp)
        assertEquals(PackagingLayout.CLASSPATH_DIR, multiLayout)
        assertEquals(sealed.toAbsolutePath().normalize(), multiRoot)

        val verified = ArchiveLayoutDetector.loadAndVerifyFromClasspath(jibCp, requireReadOnlyMountOverride = false)
        assertEquals(PackagingLayout.CLASSPATH_DIR, verified.layout)

        val roEx =
            assertThrows(SbobFailureException::class.java) {
                ArchiveLayoutDetector.loadAndVerify(PackagingLayout.CLASSPATH_DIR, sealed, requireReadOnlyMountOverride = true)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, roEx.exitCode)

        val outside = Files.createDirectories(tmp.resolve("outside"))
        val escapingCp = "${sealed.resolve("classes")}${File.pathSeparator}$outside"
        val escapeEx =
            assertThrows(SbobFailureException::class.java) {
                ArchiveLayoutDetector.detectFromClasspath(escapingCp)
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, escapeEx.exitCode)

        val link = tmp.resolve("link-dist")
        Files.createSymbolicLink(link, sealed)
        val symEx =
            assertThrows(SbobFailureException::class.java) {
                ArchiveLayoutDetector.detectFromPath(link)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, symEx.exitCode)
    }

    @Test
    fun `detects sealed CLASSPATH_DIR root from single quarkus-run jar while preserving embedded FAT_JAR`(
        @TempDir tmp: Path,
    ) {
        val quarkusApp = Files.createDirectories(tmp.resolve("quarkus-app"))
        val quarkusRunJar = quarkusApp.resolve("quarkus-run.jar")
        buildEmptyJar(quarkusRunJar)
        Files.createDirectories(quarkusApp.resolve("META-INF/sbob"))
        Files.writeString(quarkusApp.resolve("META-INF/sbob/sbob-seal.yaml"), "schemaVersion: \"1.0.0\"\n", StandardCharsets.UTF_8)

        val (dirLayout, dirRoot) = ArchiveLayoutDetector.detectFromClasspath(quarkusRunJar.toString())
        assertEquals(PackagingLayout.CLASSPATH_DIR, dirLayout)
        assertEquals(quarkusApp.toAbsolutePath().normalize(), dirRoot)

        val embeddedFatJar = quarkusApp.resolve("embedded-fat.jar")
        JarOutputStream(Files.newOutputStream(embeddedFatJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/sbob/sbob-seal.yaml"))
            jos.write("schemaVersion: \"1.0.0\"\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val (fatLayout, fatRoot) = ArchiveLayoutDetector.detectFromClasspath(embeddedFatJar.toString())
        assertEquals(PackagingLayout.FAT_JAR, fatLayout)
        assertEquals(embeddedFatJar.toAbsolutePath().normalize(), fatRoot)
    }

    private fun buildMainClass(): ByteArray =
        ClassFile.of().build(ClassDesc.of("com.acme.dist.Main")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.return_()
            }
        }

    private fun buildEmptyJar(target: Path) {
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
    }
}
