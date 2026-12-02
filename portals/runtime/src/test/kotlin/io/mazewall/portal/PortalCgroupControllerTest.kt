package io.mazewall.portal

import io.mazewall.enforcer.api.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.native.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalCgroupControllerTest {
    @Test
    fun `task limit configures a dedicated cgroup without requiring other controllers`() {
        val root = cgroupRoot("pids")
        val child = checkNotNull(RealPortalCgroupController.createAndAttach(root, 4242L, PortalWorkerProfile(maxTasks = 64)))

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

        RealPortalCgroupController.verifyTaskCount(group, 64)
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

        val handle = RealPortalCgroupController.createAndAttach(root, 4242L, profile)
        val child = checkNotNull(handle)

        assertEquals("134217728", Files.readString(child.directory.resolve("memory.max")).trim())
        assertEquals("50000 100000", Files.readString(child.directory.resolve("cpu.max")).trim())
        assertEquals("4242", Files.readString(child.directory.resolve("cgroup.procs")).trim())
    }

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

    private companion object {
        const val MIB: Long = 1024L * 1024L
    }
}
