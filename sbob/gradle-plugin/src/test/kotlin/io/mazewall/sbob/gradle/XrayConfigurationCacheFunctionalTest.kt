package io.mazewall.sbob.gradle

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

@Tag("sbob-consumer")
class XrayConfigurationCacheFunctionalTest {
    @Test
    fun `xraySbob and xrayDiffSbob store and reuse configuration cache including updateBaseline bootstrap`(
        @TempDir tmp: Path,
    ) {
        val rtJar = writeSampleJar(tmp.resolve("libs/runtime-dep.jar"), "com.acme", "rt-dep", "1.0.0")
        val apJar = writeSampleJar(tmp.resolve("libs/ap-dep.jar"), "com.acme", "ap-dep", "1.0.0")
        val coJar = writeSampleJar(tmp.resolve("libs/compile-dep.jar"), "com.acme", "compile-dep", "1.0.0")

        val cacheDir = tmp.resolve("local-build-cache")
        val execJar = writeSampleJar(tmp.resolve("libs/exec-dep.jar"), "com.acme", "exec-dep", "1.0.0", withExec = true)

        Files.writeString(
            tmp.resolve("settings.gradle.kts"),
            """
            rootProject.name = "xray-cc-fixture"
            buildCache {
                local {
                    directory = file("${escapePath(cacheDir)}")
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("build.gradle.kts"),
            """
            plugins {
                java
                id("io.mazewall.sbob")
            }

            dependencies {
                implementation(files("${escapePath(rtJar)}"))
                annotationProcessor(files("${escapePath(apJar)}"))
                compileOnly(files("${escapePath(coJar)}"))
            }

            sbob {
                xray {
                    includeAnnotationProcessors.set(
                        providers.gradleProperty("includeAp").map(String::toBoolean).orElse(false),
                    )
                    includeCompileClasspath.set(
                        providers.gradleProperty("includeCo").map(String::toBoolean).orElse(false),
                    )
                    inputJar.set(
                        providers.gradleProperty("useExecJar").map { layout.projectDirectory.file("${escapePath(execJar)}") },
                    )
                    failOnEscalation.set(
                        providers.gradleProperty("failOnEsc").map(String::toBoolean).orElse(false),
                    )
                    htmlReportFile.set(layout.buildDirectory.file("reports/sbob/xray/xray-report.html"))
                    textReportFile.set(layout.buildDirectory.file("reports/sbob/xray/xray-report.txt"))
                    diffSarifFile.set(layout.buildDirectory.file("reports/sbob/xray/xray-diff.sarif"))
                    diffTextFile.set(layout.buildDirectory.file("reports/sbob/xray/xray-diff.txt"))
                    githubSummaryFile.set(layout.buildDirectory.file("reports/sbob/xray/github-summary.md"))
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val scanRun1 = runner(tmp, "xraySbob", "--build-cache").build()
        assertEquals(TaskOutcome.SUCCESS, scanRun1.task(":xraySbob")?.outcome, scanRun1.output)
        assertTrue(scanRun1.output.contains("Configuration cache entry stored"), scanRun1.output)
        val reportJson = Files.readString(tmp.resolve("build/reports/sbob/xray/xray-report.json"))
        assertTrue(reportJson.contains("com.acme:rt-dep"))
        assertFalse(reportJson.contains("com.acme:ap-dep"))
        assertFalse(reportJson.contains("com.acme:compile-dep"))
        assertTrue(Files.isRegularFile(tmp.resolve("build/reports/sbob/xray/xray-report.md")))
        assertTrue(Files.isRegularFile(tmp.resolve("build/reports/sbob/xray/xray-report.html")))
        assertTrue(Files.isRegularFile(tmp.resolve("build/reports/sbob/xray/xray-report.txt")))

        val scanRun2 = runner(tmp, "xraySbob", "--build-cache").build()
        assertEquals(TaskOutcome.UP_TO_DATE, scanRun2.task(":xraySbob")?.outcome, scanRun2.output)
        assertTrue(scanRun2.output.contains("Reusing configuration cache."), scanRun2.output)

        Files.deleteIfExists(tmp.resolve("build/reports/sbob/xray/xray-report.json"))
        val scanCacheHit = runner(tmp, "xraySbob", "--build-cache").build()
        assertEquals(TaskOutcome.FROM_CACHE, scanCacheHit.task(":xraySbob")?.outcome, scanCacheHit.output)
        assertTrue(Files.isRegularFile(tmp.resolve("build/reports/sbob/xray/xray-report.json")))

        val scanWithExtras = runner(tmp, "xraySbob", "-PincludeAp=true", "-PincludeCo=true").build()
        assertEquals(TaskOutcome.SUCCESS, scanWithExtras.task(":xraySbob")?.outcome, scanWithExtras.output)
        val extrasJson = Files.readString(tmp.resolve("build/reports/sbob/xray/xray-report.json"))
        assertTrue(extrasJson.contains("com.acme:ap-dep"))
        assertTrue(extrasJson.contains("com.acme:compile-dep"))

        val bootstrapRun = runner(tmp, "xrayDiffSbob", "--update-baseline").build()
        assertEquals(TaskOutcome.SUCCESS, bootstrapRun.task(":xrayDiffSbob")?.outcome, bootstrapRun.output)
        assertTrue(bootstrapRun.output.contains("Configuration cache entry stored"), bootstrapRun.output)
        val baselineFile = tmp.resolve("sbob-xray-baseline.json")
        assertTrue(Files.isRegularFile(baselineFile))
        assertTrue(Files.readString(tmp.resolve("build/reports/sbob/xray/github-summary.md")).contains("BASELINE BOOTSTRAPPED"))

        val updateRun2 = runner(tmp, "xrayDiffSbob", "--update-baseline").build()
        assertEquals(TaskOutcome.SUCCESS, updateRun2.task(":xrayDiffSbob")?.outcome, updateRun2.output)
        assertTrue(updateRun2.output.contains("Reusing configuration cache."), updateRun2.output)

        val propInvalid = runner(tmp, "xrayDiffSbob", "-Psbob.xray.updateBaseline=yes").buildAndFail()
        assertTrue(propInvalid.output.contains("expected true or false"), propInvalid.output)

        val diffRun1 = runner(tmp, "xrayDiffSbob").build()
        assertEquals(TaskOutcome.SUCCESS, diffRun1.task(":xrayDiffSbob")?.outcome, diffRun1.output)
        assertTrue(diffRun1.output.contains("Configuration cache entry stored"), diffRun1.output)
        assertTrue(Files.readString(tmp.resolve("build/reports/sbob/xray/github-summary.md")).contains("NO ESCALATION"))

        val diffRun2 = runner(tmp, "xrayDiffSbob").build()
        assertEquals(TaskOutcome.UP_TO_DATE, diffRun2.task(":xrayDiffSbob")?.outcome, diffRun2.output)
        assertTrue(diffRun2.output.contains("Reusing configuration cache."), diffRun2.output)

        val escFail = runner(tmp, "xrayDiffSbob", "-PuseExecJar=true", "-PfailOnEsc=true").buildAndFail()
        assertTrue(escFail.output.contains("X-Ray capability escalation detected"), escFail.output)
        assertTrue(Files.readString(tmp.resolve("build/reports/sbob/xray/github-summary.md")).contains("ESCALATION DETECTED"))

        val propUpdate = runner(tmp, "xrayDiffSbob", "-PuseExecJar=true", "-Psbob.xray.updateBaseline=true").build()
        assertEquals(TaskOutcome.SUCCESS, propUpdate.task(":xrayDiffSbob")?.outcome, propUpdate.output)
        assertTrue(Files.readString(baselineFile).contains("com.acme:exec-dep"))
    }

    private fun runner(
        projectDir: Path,
        vararg tasks: String,
    ): GradleRunner =
        GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(*tasks, "--offline", "--configuration-cache", "--max-workers=1", "--stacktrace")

    private fun escapePath(path: Path): String = path.toAbsolutePath().toString().replace("\\", "\\\\")

    private fun writeSampleJar(
        dest: Path,
        groupId: String,
        artifactId: String,
        version: String,
        withExec: Boolean = false,
    ): Path {
        Files.createDirectories(dest.parent)
        val classBytes =
            ClassFile.of().build(ClassDesc.of("$groupId.$artifactId".replace('-', '_') + ".Sample")) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aload(0)
                        .invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                        .return_()
                }
                if (withExec) {
                    cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                        code
                            .invokestatic(
                                ClassDesc.of("java.lang.Runtime"),
                                "getRuntime",
                                java.lang.constant.MethodTypeDesc
                                    .ofDescriptor("()Ljava/lang/Runtime;"),
                            ).ldc(code.constantPool().stringEntry("id"))
                            .invokevirtual(
                                ClassDesc.of("java.lang.Runtime"),
                                "exec",
                                java.lang.constant.MethodTypeDesc
                                    .ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
                            ).pop()
                            .return_()
                    }
                }
            }
        val pom = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/maven/$groupId/$artifactId/pom.properties"))
            jos.write(pom)
            jos.closeEntry()
            val entryName = "$groupId.$artifactId".replace('-', '_').replace('.', '/') + "/Sample.class"
            jos.putNextEntry(JarEntry(entryName))
            jos.write(classBytes)
            jos.closeEntry()
        }
        return dest
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
