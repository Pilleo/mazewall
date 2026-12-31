package dev.mazewall.portal

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

internal val PROCESS_BROKER_FIXTURE_ROOT = PortalGrantRootId("fixture")

internal class ChildReceipts : ProcessLauncher by RealProcessLauncher {
    val children = CopyOnWriteArrayList<Process>()

    override fun startProcess(
        args: List<String>,
        redirectErrorStream: Boolean,
        preparation: JvmLaunchPreparation,
    ): Process = RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also(children::add)
}

internal class SocketReceipts(
    private val failNextClose: AtomicBoolean = AtomicBoolean(false),
    private val injectedCloseFailure: Throwable? = null,
) : SocketManager by RealSocketManager {
    val acquired = CopyOnWriteArrayList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    val retired = CopyOnWriteArrayList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()

    override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        RealSocketManager.createUnixServer(socketPath).also(acquired::add)

    override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        RealSocketManager.accept(serverFd).also(acquired::add)

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
        if (failNextClose.compareAndSet(true, false)) {
            injectedCloseFailure?.let { throw it }
        }
        RealSocketManager.close(fd)
        retired.add(fd)
    }

    fun assertAllRetired() {
        assertTrue(acquired.isNotEmpty(), "must observe actual acquired socket owners")
        acquired.forEach { owner ->
            assertEquals(1, retired.count { it === owner }, "each actual acquired socket owner must retire once")
        }
        assertTrue(retired.all { owner -> acquired.any { it === owner } }, "every close must belong to an observed actual owner")
    }
}
