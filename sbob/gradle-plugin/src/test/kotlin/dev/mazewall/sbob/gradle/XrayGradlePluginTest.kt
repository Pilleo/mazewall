package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class XrayGradlePluginTest {
    @Test
    fun `registers xraySbob and xrayDiffSbob conventions and effectiveBaselineFile unset toggle`(
        @TempDir tmp: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask
        val diffTask = project.tasks.getByName("xrayDiffSbob") as XrayDiffSbobTask

        assertEquals("verification", scanTask.group)
        assertEquals("verification", diffTask.group)
        assertEquals(DependencyXrayOptions.DEFAULT_MAX_WITNESSES, ext.xray.maxWitnessesPerCategory.get())
        assertFalse(ext.xray.includeAnnotationProcessors.get())
        assertFalse(ext.xray.includeCompileClasspath.get())
        assertFalse(ext.xray.allowPartial.get())
        assertFalse(ext.xray.failOnEscalation.get())
        assertFalse(ext.xray.updateBaseline.get())
        assertTrue(ext.xray.jsonReportFile.isPresent)
        assertTrue(ext.xray.markdownReportFile.isPresent)
        assertTrue(ext.xray.htmlReportFile.isPresent)
        assertFalse(ext.xray.sarifReportFile.isPresent)
        assertFalse(ext.xray.textReportFile.isPresent)
        assertFalse(ext.xray.gavCoordinate.isPresent)
        assertEquals(emptyList<String>(), ext.xray.mavenRepositories.get())
        assertTrue(ext.xray.resolveTransitiveGav.get())
        assertTrue(ext.xray.baselineFile.isPresent)
        assertTrue(ext.xray.diffJsonFile.isPresent)
        assertTrue(ext.xray.diffMarkdownFile.isPresent)
        assertTrue(ext.xray.diffHtmlFile.isPresent)
        assertFalse(ext.xray.diffSarifFile.isPresent)
        assertFalse(ext.xray.diffTextFile.isPresent)
        assertFalse(ext.xray.githubSummaryFile.isPresent)
        assertTrue(ext.xray.compareJsonFile.isPresent)
        assertTrue(ext.xray.compareMarkdownFile.isPresent)
        assertTrue(ext.xray.compareHtmlFile.isPresent)
        assertFalse(ext.xray.compareTextFile.isPresent)
        assertTrue(ext.xray.aggregateJsonFile.isPresent)
        assertTrue(ext.xray.aggregateMarkdownFile.isPresent)
        assertTrue(ext.xray.aggregateHtmlFile.isPresent)
        assertFalse(ext.xray.aggregateTextFile.isPresent)
        assertEquals("verification", project.tasks.getByName("xrayCompareSbob").group)
        assertEquals("verification", project.tasks.getByName("xrayAggregate").group)
        assertTrue(project.configurations.names.contains("sbobXrayCompare"))
        assertTrue(project.configurations.names.contains("sbobXrayReportElements"))
        assertTrue(project.configurations.names.contains("sbobXrayAggregate"))

        assertTrue(diffTask.effectiveBaselineFile.isPresent)
        diffTask.setUpdateBaselineOption(true)
        assertFalse(diffTask.effectiveBaselineFile.isPresent)
        diffTask.setUpdateBaselineOption(false)
        assertTrue(diffTask.effectiveBaselineFile.isPresent)

        ext.xray.clearDefaultReports()
        assertFalse(ext.xray.jsonReportFile.isPresent)
        assertFalse(ext.xray.markdownReportFile.isPresent)
        assertFalse(ext.xray.htmlReportFile.isPresent)
        assertFalse(ext.xray.diffJsonFile.isPresent)
        assertFalse(ext.xray.diffMarkdownFile.isPresent)
        assertFalse(ext.xray.diffHtmlFile.isPresent)
        assertFalse(ext.xray.compareJsonFile.isPresent)
        assertFalse(ext.xray.compareMarkdownFile.isPresent)
        assertFalse(ext.xray.compareHtmlFile.isPresent)
        assertFalse(ext.xray.aggregateJsonFile.isPresent)
        assertFalse(ext.xray.aggregateMarkdownFile.isPresent)
        assertFalse(ext.xray.aggregateHtmlFile.isPresent)
    }

    @Test
    fun `wires runtimeClasspath lazily and toggles annotationProcessor and compileClasspath`(
        @TempDir tmp: Path,
    ) {
        val rtJar = writeSimpleJar(tmp.resolve("rt.jar"), "com.acme:rt", "1.0.0", withExec = false)
        val apJar = writeSimpleJar(tmp.resolve("ap.jar"), "com.acme:ap", "1.0.0", withExec = false)
        val compileJar = writeSimpleJar(tmp.resolve("co.jar"), "com.acme:co", "1.0.0", withExec = false)

        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("java")
        project.pluginManager.apply("dev.mazewall.sbob")
        project.dependencies.add("implementation", project.files(rtJar))
        project.dependencies.add("annotationProcessor", project.files(apJar))
        project.dependencies.add("compileOnly", project.files(compileJar))

        val ext = project.extensions.getByType(SbobExtension::class.java)
        val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask

        assertEquals(setOf(rtJar.toFile()), scanTask.classpath.files)
        ext.xray { xray -> xray.includeAnnotationProcessors.set(true) }
        assertEquals(setOf(rtJar.toFile(), apJar.toFile()), scanTask.classpath.files)
        ext.xray { xray -> xray.includeCompileClasspath.set(true) }
        assertEquals(setOf(rtJar.toFile(), apJar.toFile(), compileJar.toFile()), scanTask.classpath.files)

        val explicitProject = ProjectBuilder.builder().withProjectDir(tmp.resolve("explicit").toFile()).build()
        explicitProject.pluginManager.apply("java")
        explicitProject.pluginManager.apply("dev.mazewall.sbob")
        explicitProject.dependencies.add("implementation", explicitProject.files(rtJar))
        val explicitExt = explicitProject.extensions.getByType(SbobExtension::class.java)
        val explicitScan = explicitProject.tasks.getByName("xraySbob") as XraySbobTask
        val explicitDiff = explicitProject.tasks.getByName("xrayDiffSbob") as XrayDiffSbobTask
        explicitExt.xray { xray ->
            xray.includeAnnotationProcessors.set(true)
            xray.includeCompileClasspath.set(true)
            xray.inputJar.set(rtJar.toFile())
        }
        assertTrue(explicitScan.classpath.files.isEmpty())
        assertTrue(explicitDiff.classpath.files.isEmpty())

        val gavProject = ProjectBuilder.builder().withProjectDir(tmp.resolve("gav-explicit").toFile()).build()
        gavProject.pluginManager.apply("java")
        gavProject.pluginManager.apply("dev.mazewall.sbob")
        gavProject.dependencies.add("implementation", gavProject.files(rtJar))
        val gavScan = gavProject.tasks.getByName("xraySbob") as XraySbobTask
        gavScan.setGavCoordinateOption("com.acme:rt:1.0.0")
        assertTrue(gavScan.classpath.files.isEmpty())

        val candProject = ProjectBuilder.builder().withProjectDir(tmp.resolve("cand-explicit").toFile()).build()
        candProject.pluginManager.apply("java")
        candProject.pluginManager.apply("dev.mazewall.sbob")
        candProject.dependencies.add("implementation", candProject.files(rtJar))
        val candExt = candProject.extensions.getByType(SbobExtension::class.java)
        val candDiff = candProject.tasks.getByName("xrayDiffSbob") as XrayDiffSbobTask
        candExt.xray.candidateFile.set(rtJar.toFile())
        assertTrue(candDiff.classpath.files.isEmpty())

        val badPropDir = Files.createDirectories(tmp.resolve("bad-prop"))
        Files.writeString(badPropDir.resolve("gradle.properties"), "sbob.xray.updateBaseline=yes\n", StandardCharsets.UTF_8)
        val badPropProject = ProjectBuilder.builder().withProjectDir(badPropDir.toFile()).build()
        badPropProject.pluginManager.apply("dev.mazewall.sbob")
        val badPropExt = badPropProject.extensions.getByType(SbobExtension::class.java)
        val badPropEx = assertThrows(RuntimeException::class.java) { badPropExt.xray.updateBaseline.get() }
        assertTrue(
            generateSequence<Throwable>(badPropEx) { it.cause }.any {
                it is IllegalArgumentException && it.message?.contains("expected true or false") == true
            },
        )

        val truePropDir = Files.createDirectories(tmp.resolve("true-prop"))
        Files.writeString(truePropDir.resolve("gradle.properties"), "sbob.xray.updateBaseline= TRUE \n", StandardCharsets.UTF_8)
        val truePropProject = ProjectBuilder.builder().withProjectDir(truePropDir.toFile()).build()
        truePropProject.pluginManager.apply("dev.mazewall.sbob")
        val truePropExt = truePropProject.extensions.getByType(SbobExtension::class.java)
        assertTrue(truePropExt.xray.updateBaseline.get())
    }

    @Test
    fun `executes xraySbob and xrayDiffSbob task actions across bootstrap update checked and missing baseline`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSimpleJar(tmp.resolve("clean.jar"), "com.acme:svc", "1.0.0", withExec = false)
        val execJar = writeSimpleJar(tmp.resolve("exec.jar"), "com.acme:svc", "2.0.0", withExec = true)

        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask
        val diffTask = project.tasks.getByName("xrayDiffSbob") as XrayDiffSbobTask

        ext.xray { xray ->
            xray.classpath.from(cleanJar.toFile())
            xray.sarifReportFile.set(tmp.resolve("out/report.sarif").toFile())
            xray.textReportFile.set(tmp.resolve("out/report.txt").toFile())
            xray.diffSarifFile.set(tmp.resolve("out/diff.sarif").toFile())
            xray.diffTextFile.set(tmp.resolve("out/diff.txt").toFile())
            xray.githubSummaryFile.set(tmp.resolve("out/summary.md").toFile())
        }
        scanTask.xray()
        assertTrue(
            Files.isRegularFile(
                ext.xray.jsonReportFile
                    .get()
                    .asFile
                    .toPath(),
            ),
        )
        assertTrue(
            Files.isRegularFile(
                ext.xray.markdownReportFile
                    .get()
                    .asFile
                    .toPath(),
            ),
        )
        assertTrue(
            Files
                .readString(
                ext.xray.htmlReportFile
                    .get()
                    .asFile
                    .toPath(),
            ).contains("Content-Security-Policy"),
        )
        assertTrue(Files.readString(tmp.resolve("out/report.sarif")).contains("mazewall-sbob-xray"))
        assertTrue(Files.isRegularFile(tmp.resolve("out/report.txt")))

        diffTask.setUpdateBaselineOption(true)
        diffTask.diffXray()
        assertTrue(
            Files
                .readString(
                ext.xray.diffHtmlFile
                    .get()
                    .asFile
                    .toPath(),
            ).contains("Content-Security-Policy"),
        )
        val baselinePath =
            ext.xray.baselineFile
                .get()
                .asFile
                .toPath()
        assertTrue(Files.isRegularFile(baselinePath))
        assertTrue(Files.readString(tmp.resolve("out/summary.md")).contains("BASELINE BOOTSTRAPPED"))

        diffTask.setUpdateBaselineOption(false)
        diffTask.diffXray()
        assertTrue(Files.readString(tmp.resolve("out/summary.md")).contains("NO ESCALATION"))

        ext.xray.inputJar.set(execJar.toFile())
        diffTask.setUpdateBaselineOption(true)
        diffTask.diffXray()
        assertTrue(Files.readString(baselinePath).contains("2.0.0"))

        val standalone = ProjectBuilder.builder().withProjectDir(tmp.resolve("standalone").toFile()).build()
        val customDiff = standalone.tasks.register("customXrayDiff", XrayDiffSbobTask::class.java).get()
        customDiff.classpath.from(cleanJar.toFile())
        val missingEx = assertThrows(SbobFailureException::class.java) { customDiff.diffXray() }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingEx.exitCode)
        customDiff.baselineFile.set(baselinePath.toFile())
        assertTrue(customDiff.effectiveBaselineFile.isPresent)
        customDiff.setUpdateBaselineOption(true)
        assertFalse(customDiff.effectiveBaselineFile.isPresent)
    }

    private fun writeSimpleJar(
        dest: Path,
        coordinate: String,
        version: String,
        withExec: Boolean,
    ): Path {
        val (groupId, artifactId) = coordinate.split(':')
        val bytes =
            ClassFile.of().build(ClassDesc.of("com.acme.svc.App")) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aload(0)
                        .invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                        .return_()
                }
                if (withExec) {
                    cb.withMethodBody("boom", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                        code
                            .invokestatic(
                                ClassDesc.of("java.lang.Runtime"),
                                "getRuntime",
                                MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;"),
                            ).ldc(code.constantPool().stringEntry("id"))
                            .invokevirtual(
                                ClassDesc.of("java.lang.Runtime"),
                                "exec",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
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
            jos.putNextEntry(JarEntry("com/acme/svc/App.class"))
            jos.write(bytes)
            jos.closeEntry()
        }
        return dest
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
