package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
import dev.mazewall.sbob.gradle.internal.TaskOptionsMapper
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import org.gradle.api.tasks.bundling.Jar
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class GradlePluginHardeningRegressionTest {
    @Test
    fun `java plugin applied after spring boot does not overwrite bootJar inputJar convention`(
        @TempDir tmp: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        project.pluginManager.apply("org.springframework.boot")
        project.pluginManager.apply("java")

        val ext = project.extensions.getByType(SbobExtension::class.java)
        val bootJar = project.tasks.getByName("bootJar") as Jar
        assertEquals(
            bootJar.archiveFile
                .get()
                .asFile
                .toPath(),
            ext.inputJar
                .get()
                .asFile
                .toPath(),
        )
    }

    @Test
    fun `PrintJlinkCommandTask POSIX-quotes output dir rejects control chars and handles bare relative file`(
        @TempDir tmp: Path,
    ) {
        val cmd = GradleTaskIoSupport.buildJlinkCommand(listOf("java.base", "java.logging"), "/opt/my'jre \$(id)")
        assertEquals(
            "jlink --add-modules java.base,java.logging --strip-debug --no-man-pages --no-header-files --output '/opt/my'\\''jre \$(id)'",
            cmd,
        )
        val ctrlEx =
            assertThrows(SbobFailureException::class.java) {
                GradleTaskIoSupport.buildJlinkCommand(listOf("java.base"), "/opt/jre\nboom")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ctrlEx.exitCode)
        val badModEx =
            assertThrows(SbobFailureException::class.java) {
                GradleTaskIoSupport.buildJlinkCommand(listOf("java.base;id"), "/opt/jre")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badModEx.exitCode)

        val relTarget = Path.of("sbob-jlink-rel-${System.nanoTime()}.txt")
        try {
            GradleTaskIoSupport.writeTextAtomicallyNoSymlink(relTarget, "$cmd\n")
            assertEquals("$cmd\n", Files.readString(relTarget, StandardCharsets.UTF_8))
        } finally {
            Files.deleteIfExists(relTarget)
        }
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val task = project.tasks.getByName("printJlinkCommand") as PrintJlinkCommandTask
        assertEquals("/opt/jre-minimal", task.jlinkOutputDir.get())
    }

    @Test
    fun `LibraryCapabilitiesSpec and TaskOptionsMapper reject delimiter injection blank module and DISABLE payload`() {
        val project = ProjectBuilder.builder().build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val caps = project.extensions.getByType(SbobExtension::class.java).libraryCapabilities
        for (bad in listOf("", "   ", "a|b:c", "a,b:c", "a:b\nc")) {
            assertThrows(SbobFailureException::class.java) { caps.allow(bad, JvmEffect.JVM_EFFECT_FS_READ) }
            assertThrows(SbobFailureException::class.java) { caps.allowStartupOnly(bad, JvmEffect.JVM_EFFECT_FS_READ) }
            assertThrows(SbobFailureException::class.java) { caps.disable(bad) }
        }
        for (raw in listOf("ALLOW| |", "ALLOW|a:b|JVM_EFFECT_FS_READ|EXTRA", "DISABLE|a:b|JVM_EFFECT_FS_READ", "ALLOW|a,b:c|")) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    TaskOptionsMapper.buildOptions(
                        TaskOptionsMapper.OptionsRequest(layout = PackagingLayout.FAT_JAR, libraryCapabilityOverrides = listOf(raw)),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `SealNativeSbobTask exposes only active output file based on detached toggle`() {
        val project = ProjectBuilder.builder().build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val task = project.tasks.getByName("sealNativeSbob") as SealNativeSbobTask

        assertTrue(task.outputBinary.isPresent)
        assertFalse(task.detachedSealFile.isPresent)

        task.detached.set(true)
        assertFalse(task.outputBinary.isPresent)
        assertTrue(task.detachedSealFile.isPresent)
    }

    @Test
    fun `tasks validate format and thresholds before writing and refuse symlink targets`(
        @TempDir tmp: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")

        val explainTask = project.tasks.getByName("explainSbob") as ExplainSbobTask
        explainTask.format.set("xml")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows(SbobFailureException::class.java) { explainTask.explain() }.exitCode)

        val sinkSitesTask = project.tasks.getByName("sinkSitesSbob") as SinkSitesSbobTask
        sinkSitesTask.format.set("xml")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows(SbobFailureException::class.java) { sinkSitesTask.emitSinkSites() }.exitCode)

        val reconcileTask = project.tasks.getByName("reconcileSbob") as ReconcileSbobTask
        val reportOut = tmp.resolve("reconcile-should-not-exist.txt")
        val draftOut = tmp.resolve("draft-should-not-exist.yaml")
        reconcileTask.reportFile.set(reportOut.toFile())
        reconcileTask.admissionDraftFile.set(draftOut.toFile())
        reconcileTask.minCoverage.set(Double.NaN)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows(SbobFailureException::class.java) { reconcileTask.reconcile() }.exitCode)
        assertFalse(Files.exists(reportOut))
        assertFalse(Files.exists(draftOut))

        reconcileTask.minCoverage.set(0.0)
        reconcileTask.format.set("xml")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows(SbobFailureException::class.java) { reconcileTask.reconcile() }.exitCode)
        assertFalse(Files.exists(reportOut))

        val target = Files.writeString(tmp.resolve("real.txt"), "keep", StandardCharsets.UTF_8)
        val link = Files.createSymbolicLink(tmp.resolve("sym.txt"), target)
        val symEx =
            assertThrows(SbobFailureException::class.java) {
                GradleTaskIoSupport.writeTextAtomicallyNoSymlink(link, "overwrite")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, symEx.exitCode)
        assertEquals("keep", Files.readString(target, StandardCharsets.UTF_8))

        val genLib = project.tasks.getByName("generateLibrarySbob") as GenerateLibrarySbobTask
        val badBaseline = Files.writeString(tmp.resolve("bad-baseline.yaml"), "not: [valid: baseline", StandardCharsets.UTF_8)
        val manifestOut = tmp.resolve("lib-should-not-exist.yaml")
        genLib.baselineManifestFile.set(badBaseline.toFile())
        genLib.manifestFile.set(manifestOut.toFile())
        assertThrows(Exception::class.java) { genLib.generateLibrary() }
        assertFalse(Files.exists(manifestOut))
    }

    @Test
    fun `enforces 0644 output permissions rejects blank referenceDate empty allow effects and avoids writing on bad trace`(
        @TempDir tmp: Path,
    ) {
        val outFile = tmp.resolve("out.txt")
        Files.writeString(outFile, "old", StandardCharsets.UTF_8)
        Files.setPosixFilePermissions(
            outFile,
            java.nio.file.attribute.PosixFilePermissions
                .fromString("rw-------"),
        )
        GradleTaskIoSupport.writeTextAtomicallyNoSymlink(outFile, "new")
        assertEquals(
            "rw-r--r--",
            java.nio.file.attribute.PosixFilePermissions
                .toString(Files.getPosixFilePermissions(outFile)),
        )

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(layout = PackagingLayout.FAT_JAR, referenceDateRaw = "   "),
                )
            }.exitCode,
        )
        for (emptyOverride in listOf("ALLOW|io.acme:lib|", "ALLOW_STARTUP|io.acme:lib|")) {
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION,
                assertThrows(SbobFailureException::class.java) {
                    TaskOptionsMapper.buildOptions(
                        TaskOptionsMapper.OptionsRequest(layout = PackagingLayout.FAT_JAR, libraryCapabilityOverrides = listOf(emptyOverride)),
                    )
                }.exitCode,
            )
        }

        val badTrace = Files.writeString(tmp.resolve("bad-trace.json"), "{invalid", StandardCharsets.UTF_8)
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val reconcileTask = project.tasks.getByName("reconcileSbob") as ReconcileSbobTask
        val reportOut = tmp.resolve("never-written-report.txt")
        val draftOut = tmp.resolve("never-written-draft.yaml")
        val minimalManifest =
            Files.writeString(
                tmp.resolve("sites.json"),
                """{"schemaVersion":"1","jarName":"app.jar","canonicalContentSha256":"${"0".repeat(64)}","sinkSites":[]}""",
                StandardCharsets.UTF_8,
            )
        reconcileTask.sinkSitesFile.set(minimalManifest.toFile())
        reconcileTask.traceFile.set(badTrace.toFile())
        reconcileTask.reportFile.set(reportOut.toFile())
        reconcileTask.admissionDraftFile.set(draftOut.toFile())
        assertThrows(Exception::class.java) { reconcileTask.reconcile() }
        assertFalse(Files.exists(reportOut))
        assertFalse(Files.exists(draftOut))
    }

    @Test
    fun `validates each popped dot-dot segment without rejecting unpopped symlinked parent`(
        @TempDir tmp: Path,
    ) {
        val realA = Files.createDirectories(tmp.resolve("real-a"))
        val symTarget = Files.createDirectories(tmp.resolve("sym-target"))
        Files.createSymbolicLink(tmp.resolve("sym"), symTarget)
        val traversalOut = realA
            .resolve("..")
            .resolve("sym")
            .resolve("..")
            .resolve("bad-out.txt")
        val traversalEx =
            assertThrows(SbobFailureException::class.java) {
                GradleTaskIoSupport.writeTextAtomicallyNoSymlink(traversalOut, "boom")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, traversalEx.exitCode)
        assertFalse(Files.exists(tmp.resolve("bad-out.txt")))

        val parentLink = Files.createSymbolicLink(tmp.resolve("parent-link"), symTarget)
        Files.createDirectories(symTarget.resolve("sub-real"))
        val validOut = parentLink
            .resolve("sub-real")
            .resolve("..")
            .resolve("out-dir")
            .resolve("ok.txt")
        GradleTaskIoSupport.writeTextAtomicallyNoSymlink(validOut, "ok")
        assertEquals("ok", Files.readString(symTarget.resolve("out-dir/ok.txt"), StandardCharsets.UTF_8))
    }
}
