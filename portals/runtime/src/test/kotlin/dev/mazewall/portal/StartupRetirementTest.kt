package dev.mazewall.portal

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.internal.PortalCgroupController
import dev.mazewall.portal.internal.PortalCgroupHandle
import dev.mazewall.portal.internal.StartupAttempt
import dev.mazewall.portal.internal.StartupRetirement
import dev.mazewall.portal.internal.WorkerResourceRetirement
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.util.UUID
import java.util.logging.Logger

class StartupRetirementTest {
    @Test
    fun `early retirement before acquisitionFinished leaves endpoint open and retires canaries after finish`() {
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mazewall-retire-test-", "portal.sock")
        val attempt = StartupAttempt(endpoint)
        val provisional = mutableSetOf(attempt)
        val retirement = StartupRetirement(unusedSockets, unusedCgroups, Logger.getLogger("test"))

        assertFalse(retirement.retireStartupAttempt(attempt, provisional))
        assertFalse(attempt.endpointRetired)
        assertFalse(attempt.fullyRetired)
        assertTrue(Files.exists(endpoint.dir))
        assertTrue(attempt in provisional)

        val landlockCanary = attempt.createLandlockCanary(UUID.randomUUID())
        val auditCanary = Files.createFile(endpoint.dir.resolve("audit-${UUID.randomUUID()}"))
        attempt.attachAuditCanaryForTest(auditCanary)
        attempt.finishAcquisition()

        assertTrue(retirement.retireStartupAttempt(attempt, provisional))
        assertTrue(attempt.endpointRetired)
        assertTrue(attempt.fullyRetired)
        assertFalse(Files.exists(landlockCanary))
        assertFalse(Files.exists(auditCanary))
        assertFalse(Files.exists(endpoint.dir))
        assertTrue(provisional.isEmpty())
    }

    @Test
    fun `retireEndpointResources still deletes canaries and closes endpoint when audit close throws`() {
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mazewall-retire-test-", "portal.sock")
        val auditCanary = Files.createFile(endpoint.dir.resolve("audit-canary"))
        val landlockCanary = Files.createFile(endpoint.dir.resolve("landlock-canary"))
        val cleanup = ResourceRetirement()
        val failures = mutableListOf<dev.mazewall.portal.internal.BrokerCleanupFailure>()
        val failingAudit = Retireable { throw IOException("audit close boom") }

        val retired = WorkerResourceRetirement.retireEndpointResources(
            cleanup = cleanup,
            label = "test worker",
            audit = failingAudit,
            auditCanary = auditCanary,
            landlockCanary = landlockCanary,
            endpoint = endpoint,
            failures = failures,
        )

        assertFalse(retired)
        assertFalse(Files.exists(auditCanary))
        assertFalse(Files.exists(landlockCanary))
        assertFalse(Files.exists(endpoint.dir))
        assertEquals(1, failures.size)
        assertEquals("test worker audit session", failures.single().resource)
    }

    private val unusedSockets = object : SocketManager {
        override fun createUnixServer(socketPath: String) = error("unused")

        override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = error("unused")

        override fun connect(socketPath: String) = error("unused")

        override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = error("unused")

        override fun sendDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
        ) = error("unused")

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) = error("unused")
    }

    private val unusedCgroups = object : PortalCgroupController {
        override fun createAndAttach(
            root: java.nio.file.Path,
            pid: Long,
            profile: PortalWorkerProfile,
        ) = error("unused")

        override fun createAndAttachOwned(
            root: java.nio.file.Path,
            pid: Long,
            profile: PortalWorkerProfile,
        ) = error("unused")

        override fun verifyTaskCount(
            handle: PortalCgroupHandle,
            maxTasks: Int,
        ) = error("unused")

        override fun sample(handle: PortalCgroupHandle) = error("unused")

        override fun release(handle: PortalCgroupHandle) = error("unused")
    }
}
