@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ArgSegment
import io.mazewall.enforcer.api.ArgSlot
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.SealedCommandTemplate
import io.mazewall.enforcer.api.SealedProcessSpawner
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

internal class SealedCommandTemplateTest {
    private val sampleExecutable: Path = Path.of("/bin/echo").toRealPath()

    @Test
    fun `builds valid template with all ArgSlot types and canonicalizes paths`(
        @TempDir tempDir: Path,
    ) {
        val roRoot = Files.createDirectory(tempDir.resolve("ro"))
        val rwRoot = Files.createDirectory(tempDir.resolve("rw"))
        val workDir = Files.createDirectory(tempDir.resolve("work"))

        val template =
            SealedCommandTemplate
                .builder(sampleExecutable)
                .workingDir(workDir)
                .allowReadOnly(roRoot)
                .allowReadWrite(rwRoot)
                .allowExecutable(Path.of("/bin/true"))
                .procAccess(ProcAccess.BASIC_SYSINFO)
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)))
                .env("APP_MODE", "batch")
                .arg("--mode")
                .arg(ArgSlot.EnumChoice("mode", setOf("fast", "safe")))
                .arg(ArgSlot.BoundedInt("count", 1, 100))
                .arg(ArgSlot.Token("tag", "^[a-z0-9_-]+$", maxLength = 32))
                .arg(ArgSlot.ScopedPath("input", roRoot, writable = false))
                .arg(ArgSlot.ScopedPath("output", rwRoot, writable = true))
                .maxDuration(Duration.ofSeconds(45))
                .denyChildProcessFork(true)
                .build()

        assertEquals(sampleExecutable, template.executable)
        assertEquals(workDir.toRealPath(), template.workingDir)
        assertEquals(setOf("mode", "count", "tag", "input", "output"), template.slotNames)
        assertEquals("/nonexistent", template.environment["HOME"])
        assertEquals("/nonexistent", template.environment["TMPDIR"])
        assertEquals("batch", template.environment["APP_MODE"])
        assertTrue(template.denyChildProcessFork)
        assertEquals(Duration.ofSeconds(45), template.maxDuration)
        assertFalse(template.toString().contains("batch"))

        val ceilingSpec = template.toHelperCeilingSpec()
        assertEquals(listOf(sampleExecutable.toString()), ceilingSpec.command)
        assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), ceilingSpec.networkPolicy)
    }

    @Test
    fun `rejects unsafe policies, redirects, root path, and missing directories`(
        @TempDir tempDir: Path,
    ) {
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).networkPolicy(ProcessNetworkPolicy.Unrestricted).build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate
                .builder(sampleExecutable)
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(tempDir.resolve("proxy.sock")))
                .build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX).build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).redirectInput(Redirect.INHERIT).build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).redirectOutput(Redirect.to(tempDir.resolve("out.txt").toFile())).build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).allowReadOnly(Path.of("/"))
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate.builder(sampleExecutable).allowReadWrite(tempDir.resolve("does-not-exist")).build()
        }
    }

    @Test
    fun `rejects loader injection environment variables and duplicate or uncovered slots`(
        @TempDir tempDir: Path,
    ) {
        val roRoot = Files.createDirectory(tempDir.resolve("ro"))
        for (badEnv in listOf("LD_PRELOAD", "PYTHONPATH", "NODE_OPTIONS", "GIT_SSH_COMMAND", "JAVA_TOOL_OPTIONS", "HOME", "TMPDIR")) {
            assertThrows<IllegalArgumentException> {
                SealedCommandTemplate.builder(sampleExecutable).env(badEnv, "evil")
            }
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate
                .builder(sampleExecutable)
                .arg(ArgSlot.EnumChoice("dup", setOf("a")))
                .arg(ArgSlot.BoundedInt("dup", 0, 1))
                .build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate
                .builder(sampleExecutable)
                .arg(ArgSlot.ScopedPath("out", tempDir, writable = false))
                .build()
        }
        assertThrows<IllegalArgumentException> {
            SealedCommandTemplate
                .builder(sampleExecutable)
                .allowReadOnly(roRoot)
                .arg(ArgSlot.ScopedPath("out", roRoot, writable = true))
                .build()
        }
    }

    @Test
    fun `validates ArgSlot and SealedProcessSpawner builder bounds`() {
        assertThrows<IllegalArgumentException> { ArgSlot.EnumChoice("x", emptySet()) }
        assertThrows<IllegalArgumentException> { ArgSlot.BoundedInt("x", 10, 5) }
        assertThrows<IllegalArgumentException> { ArgSlot.Token("bad name!", "^a$") }
        assertThrows<IllegalArgumentException> { ArgSlot.ScopedPath("root", Path.of("relative")) }
        assertThrows<IllegalArgumentException> { ArgSlot.ScopedPath("root", Path.of("/")) }
        assertThrows<IllegalArgumentException> { ArgSegment.Literal("a\u0000b") }

        val template = SealedCommandTemplate
            .builder(sampleExecutable)
            .withoutSystemLibraries()
            .arg("ok")
            .build()
        assertFalse(template.includeSystemLibraries)
        assertThrows<IllegalArgumentException> { SealedProcessSpawner.builder().register("bad id!", template) }
        assertThrows<IllegalArgumentException> { SealedProcessSpawner.builder().maxConcurrentChildren(0) }
        assertThrows<IllegalArgumentException> { SealedProcessSpawner.builder().maxConcurrentChildren(257) }
        assertThrows<IllegalArgumentException> {
            SealedProcessSpawner.builder().register("ok", template).register("ok", template)
        }
        assertThrows<IllegalArgumentException> { SealedProcessSpawner.builder().open() }
    }
}
