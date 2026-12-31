package dev.mazewall.build

import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class VerifyDependencyStateTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `valid verification metadata and lockfiles produce stamp`() {
        val task = createValidTask()
        task.verify()
        assertEquals(
            "ok\n",
            Files.readString(
                task.stampFile.asFile
            .get()
            .toPath(),
            ),
        )
    }

    @Test
    fun `fails closed when any verification metadata file is missing or empty`() {
        val missingRoot = createValidTask("missing-root")
        Files.delete(
            missingRoot.verificationMetadata.asFile
            .get()
            .toPath(),
        )
        assertThrows(IllegalStateException::class.java) { missingRoot.verify() }

        val emptyBuildLogic = createValidTask("empty-build-logic")
        Files.writeString(
            emptyBuildLogic.buildLogicVerificationMetadata.asFile
            .get()
            .toPath(),
            "<verification-metadata><components/></verification-metadata>\n",
        )
        assertThrows(IllegalStateException::class.java) { emptyBuildLogic.verify() }

        val emptyToolsCi = createValidTask("empty-tools-ci")
        Files.writeString(
            emptyToolsCi.ciToolsVerificationMetadata.asFile
            .get()
            .toPath(),
            "<verification-metadata/>\n",
        )
        assertThrows(IllegalStateException::class.java) { emptyToolsCi.verify() }
    }

    @Test
    fun `fails closed on missing comment-only or incomplete library lockfiles`() {
        val missingLock = createValidTask("missing-lock")
        val phantom = tempDir.resolve("missing-lock/absent.lockfile")
        missingLock.lockfiles.from(phantom)
        assertThrows(IllegalStateException::class.java) { missingLock.verify() }

        val emptyLock = createValidTask("empty-lock")
        val onlyComments = tempDir.resolve("empty-lock/comment.lockfile")
        Files.writeString(onlyComments, "# header\n")
        emptyLock.lockfiles.setFrom(onlyComments)
        assertThrows(IllegalStateException::class.java) { emptyLock.verify() }

        val incompleteLib = createValidTask("incomplete-lib")
        val libLock = incompleteLib.libraryLockfiles.singleFile.toPath()
        Files.writeString(libLock, "org.example:dep:1.0=compileClasspath\n")
        assertThrows(IllegalStateException::class.java) { incompleteLib.verify() }
    }

    private fun createValidTask(subdir: String = "valid"): VerifyDependencyState {
        val base = Files.createDirectories(tempDir.resolve(subdir))
        val rootMeta = base.resolve("root-meta.xml").also { Files.writeString(it, "<verification-metadata><components><component group=\"a\"/></components></verification-metadata>\n") }
        val blMeta = base.resolve("bl-meta.xml").also { Files.writeString(it, "<verification-metadata><components><component group=\"b\"/></components></verification-metadata>\n") }
        val ciMeta = base.resolve("ci-meta.xml").also { Files.writeString(it, "<verification-metadata><components><component group=\"c\"/></components></verification-metadata>\n") }
        val rootLock = base.resolve("gradle.lockfile").also { Files.writeString(it, "org.example:root:1.0=compileClasspath\n") }
        val libLock = base.resolve("lib.lockfile").also { Files.writeString(it, "org.example:lib:1.0=compileClasspath,runtimeClasspath\n") }
        val stamp = base.resolve("out/repro.stamp")

        val project = ProjectBuilder.builder().withProjectDir(base.toFile()).build()
        return project.tasks.register("verifyDeps_$subdir", VerifyDependencyState::class.java).get().apply {
            verificationMetadata.set(rootMeta.toFile())
            buildLogicVerificationMetadata.set(blMeta.toFile())
            ciToolsVerificationMetadata.set(ciMeta.toFile())
            lockfiles.from(rootLock.toFile(), libLock.toFile())
            libraryLockfiles.from(libLock.toFile())
            stampFile.set(stamp.toFile())
        }
    }
}
