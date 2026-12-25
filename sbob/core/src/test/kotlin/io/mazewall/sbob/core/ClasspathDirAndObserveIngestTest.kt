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
}
