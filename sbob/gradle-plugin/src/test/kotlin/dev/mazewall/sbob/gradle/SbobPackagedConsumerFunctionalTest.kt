package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

@Tag("sbob-consumer")
class SbobPackagedConsumerFunctionalTest {
    @Test
    fun `applies published dev_mazewall_sbob plugin offline and verifies sealed plain Java 25 JAR`(
        @TempDir tmp: Path,
    ) {
        val repo = requiredProperty("sbob.consumer.repo")
        val offlineRepo = requiredProperty("sbob.consumer.offlineRepo")
        val offlineManifest = Path.of(requiredProperty("sbob.consumer.offlineManifest"))
        val consumerTemplateDir = Path.of(requiredProperty("sbob.consumer.projectDir"))
        val gradlew = requiredProperty("sbob.consumer.gradlew")
        val version = requiredProperty("sbob.consumer.version")

        assertTrue(Files.isRegularFile(offlineManifest), "Missing staged offline repo manifest: $offlineManifest")
        assertTrue(Files.isDirectory(consumerTemplateDir), "Missing consumer template dir: $consumerTemplateDir")

        val consumerDir = tmp.resolve("sbob-plugin-consumer")
        copyDirectory(consumerTemplateDir, consumerDir)
        val sampleJar = buildSyntheticPlainJvmJar(tmp.resolve("sample-raw.jar"))

        val command =
            listOf(
                gradlew,
                "-p",
                consumerDir.toAbsolutePath().toString(),
                "verifySealedConsumerJar",
                "--offline",
                "--no-daemon",
                "--no-build-cache",
                "--no-configuration-cache",
                "--console=plain",
                "-PsbobRepository=$repo",
                "-PsbobOfflineRepo=$offlineRepo",
                "-PsbobVersion=$version",
                "-PsampleInputJar=${sampleJar.toAbsolutePath()}",
            )
        val process =
            ProcessBuilder(command)
                .apply { environment()["JAVA_HOME"] = System.getProperty("java.home") }
                .redirectErrorStream(true)
                .start()
        val output = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
        val exitCode = process.waitFor()
        assertEquals(0, exitCode, "Packaged consumer Gradle build failed:\n$output")
        assertTrue(output.contains("SBOB_PACKAGED_CONSUMER_OK"), "Missing consumer sentinel in output:\n$output")

        val sealedJar = consumerDir.resolve("build/libs/app-sbob-sealed.jar")
        assertTrue(Files.isRegularFile(sealedJar), "Expected sealed JAR at $sealedJar")
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertEquals("sample-raw.jar", verified.sealManifest.subject.jarName)
        assertTrue(
            Sha256.isValidHex(verified.sealManifest.subject.canonicalContentSha256),
            "Expected valid canonicalContentSha256 hex digest",
        )
        assertEquals(
            "User",
            verified.baseProfile.metadata.annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY],
        )
        assertTrue(verified.loaderClassDigests.isEmpty(), "Expected empty loaderClassDigests for plain JAR")
        assertTrue(verified.archiveRuntimeProperties.isEmpty(), "Expected empty archiveRuntimeProperties without adapter")
        assertTrue("com/acme/orders/SampleApp" in verified.allowedClasses, "Expected SampleApp in allowedClasses")
    }

    private fun requiredProperty(name: String): String =
        requireNotNull(System.getProperty(name)?.takeIf(String::isNotBlank)) {
            "Missing required system property '$name'"
        }

    private fun copyDirectory(
        source: Path,
        target: Path,
    ) {
        Files.walk(source).use { stream ->
            stream.forEach { src ->
                val relative = source.relativize(src)
                val dest = target.resolve(relative)
                if (Files.isDirectory(src)) {
                    Files.createDirectories(dest)
                } else {
                    Files.createDirectories(dest.parent)
                    Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING)
                }
            }
        }
    }

    private fun buildSyntheticPlainJvmJar(dest: Path): Path {
        val cf = ClassFile.of()
        val appBytes = buildSimpleClass(cf, "com/acme/orders/SampleApp", withMain = true)
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: com.acme.orders.SampleApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)

        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            listOf(
                "META-INF/MANIFEST.MF" to manifest,
                "com/acme/orders/SampleApp.class" to appBytes,
            ).forEach { (path, bytes) ->
                jos.putNextEntry(JarEntry(path))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return dest
    }

    private fun buildSimpleClass(
        cf: ClassFile,
        internalName: String,
        withMain: Boolean,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_25, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (withMain) {
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
