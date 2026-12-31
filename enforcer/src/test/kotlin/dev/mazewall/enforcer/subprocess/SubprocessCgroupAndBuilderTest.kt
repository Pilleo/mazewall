@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcessCgroupLimits
import dev.mazewall.platform.cgroup.CgroupV2Controller
import dev.mazewall.platform.cgroup.CgroupV2UnavailableException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

internal class SubprocessCgroupAndBuilderTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `MazewallProcess builder exposes denyChildProcessFork and cgroupLimits`() {
        val exec = Path.of("/bin/true")
        val defaultSpec = MazewallProcess.builder(exec).buildSpecWithHostEnv(emptyMap(), tempDir)
        assertFalse(defaultSpec.denyChildProcessFork)
        assertEquals(null, defaultSpec.cgroupLimits)

        val limits = ProcessCgroupLimits(delegatedRoot = tempDir, pidsMax = 16L, memoryMaxBytes = 64L * 1024L * 1024L)
        val restrictedSpec =
            MazewallProcess
                .builder(exec)
                .denyChildProcessFork()
                .cgroupLimits(limits)
                .buildSpecWithHostEnv(emptyMap(), tempDir)
        assertTrue(restrictedSpec.denyChildProcessFork)
        assertEquals(limits, restrictedSpec.cgroupLimits)
        assertTrue(restrictedSpec != defaultSpec)
        assertTrue(restrictedSpec.toString().contains("denyChildProcessFork=true"))

        val explicitFalse = MazewallProcess.builder(exec).denyChildProcessFork(false).buildSpecWithHostEnv(emptyMap(), tempDir)
        assertFalse(explicitFalse.denyChildProcessFork)
    }

    @Test
    fun `ProcessCgroupLimits validates root path and positive bounds`() {
        assertThrows<IllegalArgumentException> { ProcessCgroupLimits(Path.of("relative")) }
        assertThrows<IllegalArgumentException> { ProcessCgroupLimits(tempDir, pidsMax = 0L) }
        assertThrows<IllegalArgumentException> { ProcessCgroupLimits(tempDir, pidsMax = -1L) }
        assertThrows<IllegalArgumentException> { ProcessCgroupLimits(tempDir, memoryMaxBytes = 0L) }
        assertThrows<IllegalArgumentException> { ProcessCgroupLimits(tempDir, memoryMaxBytes = -10L) }
    }

    @Test
    fun `SubprocessCgroupScope writes limits, attaches pid, kills and releases directory`() {
        val childDir = Files.createDirectory(tempDir.resolve("cgroup-child"))
        Files.writeString(childDir.resolve("pids.max"), "max\n")
        Files.writeString(childDir.resolve("memory.max"), "max\n")
        Files.writeString(childDir.resolve("cgroup.procs"), "")
        Files.writeString(childDir.resolve("cgroup.kill"), "0\n")

        var killValueBeforeDelete: String? = null
        val controller =
            CgroupV2Controller(
                readProcs = { "" },
                deleteDirectory = { dir ->
                    killValueBeforeDelete = Files.readString(dir.resolve("cgroup.kill"))
                    dir.toFile().deleteRecursively()
                },
                releaseTimeoutMs = 100L,
            )

        // Real cgroupfs auto-creates pids.max / memory.max / cgroup.procs / cgroup.kill inside mkdir;
        // verify writeControl, attach, and killAndRelease semantics directly.
        controller.writeControl(childDir.resolve("pids.max"), "32")
        controller.writeControl(childDir.resolve("memory.max"), "${128L * 1024L * 1024L}")
        assertEquals("32\n", Files.readString(childDir.resolve("pids.max")))
        assertEquals("${128L * 1024L * 1024L}\n", Files.readString(childDir.resolve("memory.max")))

        val scope = SubprocessCgroupScope(childDir, controller)
        scope.attach(12345)
        assertEquals("12345\n", Files.readString(childDir.resolve("cgroup.procs")))

        scope.killAndRelease()
        assertEquals("1\n", killValueBeforeDelete)
        assertFalse(Files.exists(childDir))

        // Idempotent second call
        scope.killAndRelease()
    }

    @Test
    fun `SubprocessCgroupScope fails closed when required controller missing`() {
        val root = Files.createDirectory(tempDir.resolve("cgroup-missing-ctrl"))
        Files.writeString(root.resolve("cgroup.subtree_control"), "cpu\n")
        val limits = ProcessCgroupLimits(delegatedRoot = root, pidsMax = 8L)
        assertThrows<CgroupV2UnavailableException> {
            SubprocessCgroupScope.create(limits, spawnId = 1L)
        }
    }
}
