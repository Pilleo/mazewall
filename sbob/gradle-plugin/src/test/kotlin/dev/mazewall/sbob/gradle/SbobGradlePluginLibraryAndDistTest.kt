package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import org.gradle.testfixtures.ProjectBuilder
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
import java.util.zip.ZipFile

class SbobGradlePluginLibraryAndDistTest {
    @Test
    fun `executes generateLibrarySbob sealLibrarySbob escalation failure and sealClasspathDirSbob`(
        @TempDir tmp: Path,
    ) {
        val projectDir = Files.createDirectories(tmp.resolve("proj"))
        val libV1 = buildLibJar(tmp.resolve("lib-v1.jar"), withEnv = false)
        val libV2 = buildLibJar(tmp.resolve("lib-v2.jar"), withEnv = true)
        val project = ProjectBuilder.builder().withProjectDir(projectDir.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        ext.inputJar.set(libV1.toFile())
        ext.libraryModule.set("com.acme:gradle-lib")
        ext.libraryVersion.set("1.0.0")

        val genLib = project.tasks.getByName("generateLibrarySbob") as GenerateLibrarySbobTask
        genLib.generateLibrary()
        val manifestFile = ext.libraryManifestFile
            .get()
            .asFile
            .toPath()
        assertTrue(Files.isRegularFile(manifestFile))

        val sealLib = project.tasks.getByName("sealLibrarySbob") as SealLibrarySbobTask
        sealLib.sealLibrary()
        val sealedLib = ext.sealedLibraryOutputJar
            .get()
            .asFile
            .toPath()
        ZipFile(sealedLib.toFile()).use { zf ->
            assertTrue(zf.getEntry(SbobSealManifest.PATH_LIBRARY_YAML) != null)
        }

        val escalatedOut = tmp.resolve("escalated.yaml")
        ext.inputJar.set(libV2.toFile())
        ext.libraryBaselineFile.set(manifestFile.toFile())
        ext.failOnLibraryEscalation.set(true)
        ext.libraryManifestFile.set(escalatedOut.toFile())
        val ex = assertThrows(SbobFailureException::class.java) { genLib.generateLibrary() }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)

        val dist = tmp.resolve("dist")
        val clsDir = Files.createDirectories(dist.resolve("classes/com/acme/g"))
        Files.createDirectories(dist.resolve("classes/META-INF"))
        Files.writeString(
            dist.resolve("classes/META-INF/MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.g.Main\n\n",
            StandardCharsets.UTF_8,
        )
        Files.write(clsDir.resolve("Main.class"), buildMainClass("com.acme.g.Main"))
        Files.write(clsDir.resolve("Seen.class"), buildEmptyClass("com.acme.g.Seen"))
        val observe = tmp.resolve("observe.json")
        Files.writeString(observe, """{"mode":"observe","missingClasses":["com.acme.g.Seen"]}""", StandardCharsets.UTF_8)
        ext.classpathDir.set(dist.toFile())
        ext.observeReports.from(observe.toFile())

        val sealDir = project.tasks.getByName("sealClasspathDirSbob") as SealClasspathDirTask
        sealDir.sealDir()
        val outDir = ext.sealedClasspathOutputDir
            .get()
            .asFile
            .toPath()
        val bundle = SealVerifier.loadVerifiedClasspathDir(outDir)
        assertTrue("com/acme/g/Seen" in bundle.allowedClasses)

        val baseProfile = outDir.resolve(SbobSealManifest.PATH_JVM_YAML)
        val escProfile = tmp.resolve("escalated-sbob-jvm.yaml")
        val rawBase = Files.readString(baseProfile, StandardCharsets.UTF_8)
        val escText =
            if (rawBase.contains("appEnvVars: []")) {
                rawBase.replace("appEnvVars: []", "appEnvVars:\n  - GRADLE_DIFF_SECRET")
            } else {
                rawBase + "\nenvironmentContract:\n  appEnvVars:\n    - GRADLE_DIFF_SECRET\n"
            }
        Files.writeString(escProfile, escText, StandardCharsets.UTF_8)
        val diffTask = project.tasks.getByName("diffSbob") as DiffSbobTask
        ext.diffBaselineFile.set(baseProfile.toFile())
        ext.diffCandidateFile.set(baseProfile.toFile())
        ext.diffFormat.set("markdown")
        diffTask.diffProfiles()
        assertTrue(
            Files
                .readString(
                    ext.diffReportFile
                    .get()
                    .asFile
                    .toPath(),
                    StandardCharsets.UTF_8,
                ).contains("NO ESCALATION"),
        )
        ext.diffCandidateFile.set(escProfile.toFile())
        ext.diffFormat.set("sarif")
        ext.failOnDiffEscalation.set(true)
        val diffEx = assertThrows(SbobFailureException::class.java) { diffTask.diffProfiles() }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, diffEx.exitCode)
        assertTrue(
            Files
                .readString(
                    ext.diffReportFile
                    .get()
                    .asFile
                    .toPath(),
                    StandardCharsets.UTF_8,
                ).contains("SBOB-DIFF-ENV-VAR"),
        )
    }

    private fun buildLibJar(
        target: Path,
        withEnv: Boolean,
    ): Path {
        val bytes =
            ClassFile.of().build(ClassDesc.of("com.acme.glib.Api")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("go", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    if (withEnv) {
                        code
                            .ldc(code.constantPool().stringEntry("GRADLE_LIB_SECRET"))
                            .invokestatic(
                                ClassDesc.of("java.lang.System"),
                                "getenv",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                            ).pop()
                    }
                    code.return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/glib/Api.class"))
            jos.write(bytes)
            jos.closeEntry()
        }
        return target
    }

    private fun buildMainClass(name: String): ByteArray =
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
}
