package dev.mazewall.sbob.gradle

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
                id("dev.mazewall.sbob")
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

    @Test
    fun `xraySbob and xrayDiffSbob support appPackages entryClass extraSinksFiles and policyFile under configuration cache`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("libs/clean.jar"), "com.acme", "svc", "1.0.0", withExec = false)
        val execJar = writeSampleJar(tmp.resolve("libs/exec.jar"), "com.acme", "svc", "2.0.0", withExec = true)
        val sinkB = tmp.resolve("config/b-sinks.tsv")
        val sinkA = tmp.resolve("config/a-sinks.tsv")
        Files.createDirectories(sinkA.parent)
        Files.writeString(sinkB, "# optional extra sink B\n", StandardCharsets.UTF_8)
        Files.writeString(
            sinkA,
            "EXACT\tcom/acme/svc/Sample#helper()V\tNET_CONNECT_TCP\n",
            StandardCharsets.UTF_8,
        )
        val policyFile = tmp.resolve("config/xray-policy.yaml")
        Files.writeString(
            policyFile,
            """
            version: 1
            ignore:
              - artifact: "com.acme:svc"
                capabilities:
                  - EXEC
                reason: "CC functional waiver"
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("settings.gradle.kts"),
            """rootProject.name = "xray-phase2-cc-fixture"""",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("build.gradle.kts"),
            """
            plugins {
                id("dev.mazewall.sbob")
            }

            sbob {
                xray {
                    inputJar.set(
                        providers.gradleProperty("useExec").map { layout.projectDirectory.file("${escapePath(execJar)}") }
                            .orElse(layout.projectDirectory.file("${escapePath(cleanJar)}")),
                    )
                    entryClass.set("com.acme.svc.Sample")
                    appPackages.set(listOf("com.acme.svc"))
                    extraSinksFiles.from(
                        layout.projectDirectory.file("${escapePath(sinkB)}"),
                        layout.projectDirectory.file("${escapePath(sinkA)}"),
                    )
                    policyFile.set(
                        providers.gradleProperty("usePolicy").map { layout.projectDirectory.file("${escapePath(policyFile)}") },
                    )
                    failOnEscalation.set(
                        providers.gradleProperty("failOnEsc").map(String::toBoolean).orElse(false),
                    )
                    githubSummaryFile.set(layout.buildDirectory.file("reports/sbob/xray/github-summary.md"))
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val scanRun1 = runner(tmp, "xraySbob").build()
        assertEquals(TaskOutcome.SUCCESS, scanRun1.task(":xraySbob")?.outcome, scanRun1.output)
        assertTrue(scanRun1.output.contains("Configuration cache entry stored"), scanRun1.output)
        val reportJson = Files.readString(tmp.resolve("build/reports/sbob/xray/xray-report.json"))
        assertTrue(reportJson.contains("com/acme/svc/"), reportJson)
        assertTrue(reportJson.contains("APP_REACHABILITY_APPROXIMATE"), reportJson)

        val scanRun2 = runner(tmp, "xraySbob").build()
        assertEquals(TaskOutcome.UP_TO_DATE, scanRun2.task(":xraySbob")?.outcome, scanRun2.output)
        assertTrue(scanRun2.output.contains("Reusing configuration cache."), scanRun2.output)

        val bootstrap = runner(tmp, "xrayDiffSbob", "--update-baseline").build()
        assertEquals(TaskOutcome.SUCCESS, bootstrap.task(":xrayDiffSbob")?.outcome, bootstrap.output)

        val diffRun1 = runner(tmp, "xrayDiffSbob", "-PuseExec=true", "-PusePolicy=true", "-PfailOnEsc=true").build()
        assertEquals(TaskOutcome.SUCCESS, diffRun1.task(":xrayDiffSbob")?.outcome, diffRun1.output)
        assertTrue(diffRun1.output.contains("Configuration cache entry stored"), diffRun1.output)
        val summary = Files.readString(tmp.resolve("build/reports/sbob/xray/github-summary.md"))
        assertTrue(summary.contains("NO ESCALATION"), summary)
        assertTrue(summary.contains("Policy audit:"), summary)
        assertTrue(summary.contains("CC functional waiver"), summary)

        val diffRun2 = runner(tmp, "xrayDiffSbob", "-PuseExec=true", "-PusePolicy=true", "-PfailOnEsc=true").build()
        assertEquals(TaskOutcome.UP_TO_DATE, diffRun2.task(":xrayDiffSbob")?.outcome, diffRun2.output)
        assertTrue(diffRun2.output.contains("Reusing configuration cache."), diffRun2.output)
    }

    @Test
    fun `default HTML emission xrayCompareSbob and multi-project xrayAggregate work under configuration cache`(
        @TempDir tmp: Path,
    ) {
        val libJar = writeSampleJar(tmp.resolve("libs/lib-a.jar"), "com.acme", "lib-a", "1.0.0", withExec = false)
        val execJar = writeSampleJar(tmp.resolve("libs/lib-b.jar"), "com.acme", "lib-b", "1.0.0", withExec = true)
        Files.createDirectories(tmp.resolve("lib"))
        Files.createDirectories(tmp.resolve("app"))

        Files.writeString(
            tmp.resolve("settings.gradle.kts"),
            """
            rootProject.name = "xray-m2-cc-root"
            include("lib", "app")
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("build.gradle.kts"),
            """
            plugins {
                id("dev.mazewall.sbob")
            }

            dependencies {
                sbobXrayCompare(files("${escapePath(libJar)}", "${escapePath(execJar)}"))
                sbobXrayAggregate(project(":lib"))
            }

            sbob {
                xray {
                    inputJar.set(layout.projectDirectory.file("${escapePath(libJar)}"))
                    sarifReportFile.set(layout.buildDirectory.file("reports/sbob/xray/xray-report.sarif"))
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("lib/build.gradle.kts"),
            """
            plugins {
                java
                id("dev.mazewall.sbob")
            }

            dependencies {
                implementation(files("${escapePath(libJar)}"))
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            tmp.resolve("app/build.gradle.kts"),
            """
            plugins {
                java
                id("dev.mazewall.sbob")
            }

            dependencies {
                implementation(files("${escapePath(execJar)}"))
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val run1 = runner(tmp, ":xraySbob", ":xrayDiffSbob", "--update-baseline", ":xrayCompareSbob", ":xrayAggregate").build()
        assertEquals(TaskOutcome.SUCCESS, run1.task(":xraySbob")?.outcome, run1.output)
        assertEquals(TaskOutcome.SUCCESS, run1.task(":xrayDiffSbob")?.outcome, run1.output)
        assertEquals(TaskOutcome.SUCCESS, run1.task(":xrayCompareSbob")?.outcome, run1.output)
        assertEquals(TaskOutcome.SUCCESS, run1.task(":lib:xraySbob")?.outcome, run1.output)
        assertEquals(TaskOutcome.SUCCESS, run1.task(":app:xraySbob")?.outcome, run1.output)
        assertEquals(TaskOutcome.SUCCESS, run1.task(":xrayAggregate")?.outcome, run1.output)
        assertTrue(run1.output.contains("Configuration cache entry stored"), run1.output)

        val reports = tmp.resolve("build/reports/sbob/xray")
        assertTrue(Files.readString(reports.resolve("xray-report.html")).contains("Content-Security-Policy"))
        assertTrue(Files.readString(reports.resolve("xray-report.sarif")).contains("mazewall-sbob-xray"))
        assertTrue(Files.readString(reports.resolve("xray-diff.html")).contains("Content-Security-Policy"))
        assertTrue(Files.readString(reports.resolve("xray-compare.json")).contains("JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(Files.readString(reports.resolve("xray-compare.md")).contains("lib-b"))
        assertTrue(Files.readString(reports.resolve("xray-compare.html")).contains("Content-Security-Policy"))
        val aggregateJson = Files.readString(reports.resolve("xray-aggregate.json"))
        assertTrue(aggregateJson.contains("com.acme:lib-a"))
        assertTrue(aggregateJson.contains("com.acme:lib-b"))
        assertEquals(1, Regex("\"id\"\\s*:\\s*\"com\\.acme:lib-a\"").findAll(aggregateJson).count(), aggregateJson)
        assertTrue(Files.isRegularFile(reports.resolve("xray-aggregate.md")))
        assertTrue(Files.readString(reports.resolve("xray-aggregate.html")).contains("Content-Security-Policy"))

        val run2 = runner(tmp, ":xraySbob", ":xrayCompareSbob", ":xrayAggregate").build()
        assertEquals(TaskOutcome.UP_TO_DATE, run2.task(":xraySbob")?.outcome, run2.output)
        assertEquals(TaskOutcome.UP_TO_DATE, run2.task(":xrayCompareSbob")?.outcome, run2.output)
        assertEquals(TaskOutcome.UP_TO_DATE, run2.task(":xrayAggregate")?.outcome, run2.output)
        assertTrue(run2.output.contains("Configuration cache entry stored"), run2.output)

        val run3 = runner(tmp, ":xraySbob", ":xrayCompareSbob", ":xrayAggregate").build()
        assertEquals(TaskOutcome.UP_TO_DATE, run3.task(":xraySbob")?.outcome, run3.output)
        assertEquals(TaskOutcome.UP_TO_DATE, run3.task(":xrayCompareSbob")?.outcome, run3.output)
        assertEquals(TaskOutcome.UP_TO_DATE, run3.task(":xrayAggregate")?.outcome, run3.output)
        assertTrue(run3.output.contains("Reusing configuration cache."), run3.output)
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
