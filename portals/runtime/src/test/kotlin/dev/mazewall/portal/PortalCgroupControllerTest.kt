package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.LocalPortalCgroupController
import dev.mazewall.portal.internal.PortalCgroupHandle
import dev.mazewall.portal.internal.RealPortalCgroupController
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalCgroupControllerTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `failed cgroup creation leaves the previous owner directory intact`() {
        val existing = Files.createDirectory(directory.resolve("existing"))

        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createConfiguredDirectory(existing) { error("must not configure previous owner") }
        }

        assertIs<FileAlreadyExistsException>(failure.suppressed.single())
        assertTrue(Files.isDirectory(existing))
    }

    @Test
    fun `owned cgroup setup failure attempts cleanup and retains refusal evidence`() {
        val failure = IOException("configuration refused")
        val empty = directory.resolve("empty")
        val removed = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createConfiguredDirectory(empty) { throw failure }
        }
        assertSame(failure, removed.suppressed.single())
        assertFalse(Files.exists(empty))

        val populated = directory.resolve("populated")
        val retained = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createConfiguredDirectory(populated) {
                Files.writeString(populated.resolve("fixture"), "blocks removal")
                throw failure
            }
        }
        assertSame(failure, retained.suppressed.first())
        assertIs<DirectoryNotEmptyException>(retained.suppressed.last())
    }

    @Test
    fun `I O readback requires one matching row per device and every requested rate`() {
        val first = PortalBlockIoLimit(8, 0, readBytesPerSecond = 4096, writeOperationsPerSecond = 32)
        val second = PortalBlockIoLimit(8, 16, readOperationsPerSecond = 16)
        val firstRow = "8:0 rbps=4096 wbps=max riops=max wiops=32"
        val secondRow = "8:16 rbps=max wbps=max riops=16 wiops=max"

        assertTrue(first.isApplied(listOf(secondRow, firstRow)))
        assertTrue(second.isApplied(listOf(firstRow, secondRow)))
        assertFalse(first.isApplied(listOf(secondRow)))
        assertFalse(first.isApplied(listOf(firstRow.replace("wiops=32", "wiops=64"))))
        assertFalse(first.isApplied(listOf(firstRow, firstRow)))
    }

    @Test
    fun `block I O profile writes the requested device and rate keys before attachment`() {
        val root = cgroupRoot("io")
        val profile = blockIoProfile()

        val child = checkNotNull(simulatedCgroupController().createAndAttach(root, 4242L, blockIoProfile()))

        assertEquals("8:0 rbps=4096 wiops=32", Files.readString(child.directory.resolve("io.max")).trim())
        assertEquals("4242", Files.readString(child.directory.resolve("cgroup.procs")).trim())
    }

    @Test
    fun `disabled I O controller rejects before creating a worker group`() {
        val root = cgroupRoot("pids")
        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            simulatedCgroupController().createAndAttach(root, 4242L, blockIoProfile())
        }

        assertTrue(failure.message.orEmpty().contains("controller 'io'"))
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { Files.isDirectory(it) } })
    }

    @Test
    fun `task limit configures a dedicated cgroup without requiring other controllers`() {
        val root = cgroupRoot("pids")
        val child = checkNotNull(simulatedCgroupController().createAndAttach(root, 4242L, PortalWorkerProfile(maxTasks = 64)))

        assertEquals("64", Files.readString(child.directory.resolve("pids.max")).trim())
        assertEquals("4242", Files.readString(child.directory.resolve("cgroup.procs")).trim())
    }

    @Test
    fun `disabled task controller prevents cgroup creation`() {
        val root = cgroupRoot("memory pids")
        Files.writeString(root.resolve("cgroup.subtree_control"), "memory\n")

        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createAndAttach(root, 4242L, PortalWorkerProfile(maxTasks = 64))
        }
        assertTrue(failure.message.orEmpty().contains("pids"))
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { Files.isDirectory(it) } })
    }

    @Test
    fun `task count equal to the configured cap is admitted`() {
        val group = PortalCgroupHandle(Files.createTempDirectory("portal-task-count"))
        Files.writeString(group.directory.resolve("pids.current"), "64\n")

        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            RealPortalCgroupController.verifyTaskCount(group, 64)
        }
    }

    @Test
    fun `unreadable task count fails closed`() {
        val group = PortalCgroupHandle(Files.createTempDirectory("portal-task-count"))

        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.verifyTaskCount(group, 64)
        }

        assertTrue(failure.message.orEmpty().contains("could not read worker pids.current"))
    }

    @Test
    fun `invalid or empty cgroup task count fails closed`() {
        val group = PortalCgroupHandle(Files.createTempDirectory("portal-task-count"))
        for (invalidCount in listOf("0", "-1", "unknown", "")) {
            Files.writeString(group.directory.resolve("pids.current"), "$invalidCount\n")

            val failure = assertFailsWith<PortalCgroupUnavailableException> {
                RealPortalCgroupController.verifyTaskCount(group, 64)
            }

            assertTrue(failure.message.orEmpty().contains("not a positive task count"), failure.message)
        }
    }

    @Test
    fun `applies limits before attaching worker pid`() {
        val root = cgroupRoot("memory cpu")
        val profile = PortalWorkerProfile(64L * MIB, 128L * MIB, PortalCpuLimit(Duration.ofMillis(50), Duration.ofMillis(100)))

        val handle = simulatedCgroupController().createAndAttach(root, 4242L, profile)
        val child = checkNotNull(handle)

        assertEquals("134217728", Files.readString(child.directory.resolve("memory.max")).trim())
        assertEquals("50000 100000", Files.readString(child.directory.resolve("cpu.max")).trim())
        assertEquals("4242", Files.readString(child.directory.resolve("cgroup.procs")).trim())
    }

    @Test
    fun `missing control files fail closed without creating regular files`() {
        val root = cgroupRoot("memory")
        val failure =
            assertFailsWith<PortalCgroupUnavailableException> {
                RealPortalCgroupController.createAndAttach(root, 4242L, PortalWorkerProfile(64L * MIB, 128L * MIB))
            }
        assertTrue(failure.message.orEmpty().contains("could not create or attach worker cgroup"))
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { Files.isDirectory(it) } })
    }

    private fun simulatedCgroupController(): LocalPortalCgroupController =
        LocalPortalCgroupController(
            createGroupDirectory = { directory ->
                Files.createDirectory(directory).also { dir ->
                    for (name in listOf("cgroup.procs", "memory.max", "cpu.max", "pids.max", "io.max")) {
                        Files.createFile(dir.resolve(name))
                    }
                }
            },
        )

    @Test
    fun `missing requested controller fails closed`() {
        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createAndAttach(
                cgroupRoot("memory"),
                4242L,
                PortalWorkerProfile(64L * MIB, 128L * MIB, PortalCpuLimit(Duration.ofMillis(50), Duration.ofMillis(100))),
            )
        }

        assertTrue(failure.message!!.contains("cpu"))
    }

    @Test
    fun `available but disabled controller rejects before creating a worker cgroup`() {
        val root = cgroupRoot("memory cpu")
        val profile = PortalWorkerProfile(64L * MIB, 128L * MIB)
        Files.writeString(root.resolve("cgroup.subtree_control"), "cpu\n")

        val failure = assertFailsWith<PortalCgroupUnavailableException> {
            RealPortalCgroupController.createAndAttach(root, 4242L, profile)
        }
        assertTrue(failure.message.orEmpty().contains("memory"))
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { Files.isDirectory(it) } })
    }

    @Test
    fun `unbounded profile does not create a cgroup`() {
        val root = cgroupRoot("memory cpu")

        assertEquals(null, RealPortalCgroupController.createAndAttach(root, 4242L, PortalWorkerProfile()))
        assertEquals(4, Files.list(root).use { it.count() })
    }

    private fun cgroupRoot(controllers: String) =
        Files.createTempDirectory("portal-cgroup").also { root ->
            Files.writeString(root.resolve("cgroup.controllers"), controllers)
            Files.writeString(root.resolve("cgroup.subtree_control"), controllers)
            Files.writeString(root.resolve("memory.max"), "max")
            Files.writeString(root.resolve("cpu.max"), "max 100000")
        }

    private fun blockIoProfile(): PortalWorkerProfile =
        PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(blockIo = listOf(PortalBlockIoLimit(8, 0, readBytesPerSecond = 4096, writeOperationsPerSecond = 32))))

    private companion object {
        const val MIB: Long = 1024L * 1024L
    }
}
