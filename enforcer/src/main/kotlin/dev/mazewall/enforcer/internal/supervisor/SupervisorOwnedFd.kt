package dev.mazewall.enforcer.internal.supervisor
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.retireAfter

/** Ownership originates only in a successful native descriptor-producing call. */
internal class SupervisorOwnedFd(
    val handle: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    private val fileSystem: NativeFileSystem,
) : Retireable {
    /** A successful native acquisition must not leak if releasing its prerequisite fails. */
    fun produce(acquire: () -> SupervisorDescriptorResult): SupervisorDescriptorResult {
        var produced: SupervisorDescriptorResult? = null
        return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = { retireAfter { acquire().also { result -> produced = result } } },
            rollback = { (produced as? SupervisorDescriptorResult.Opened)?.descriptor?.retire() },
        )
    }

    override fun retire() {
        if (!handle.isLiveForIo()) return
        when (val result = fileSystem.close(handle)) {
            is LinuxNative.SyscallResult.Success -> Unit
            is LinuxNative.SyscallResult.Error -> throw SupervisorCloseFailure(handle.value, result.errno)
        }
    }
}

internal class SupervisorCloseFailure(
    fd: Int,
    val errno: Int,
) : IllegalStateException("Supervisor close fd=$fd failed with errno=$errno")

internal sealed interface SupervisorDescriptorResult {
    data class Opened(
        val descriptor: SupervisorOwnedFd,
    ) : SupervisorDescriptorResult

    data class Denied(
        val errno: Int,
    ) : SupervisorDescriptorResult

    companion object {
        fun from(
            result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
            engine: NativeEngine,
        ): SupervisorDescriptorResult =
            when (result) {
                is LinuxNative.SyscallResult.Error -> Denied(result.errno)
                is LinuxNative.SyscallResult.Success ->
                    if (result.value in 0..Int.MAX_VALUE.toLong()) {
                        Opened(SupervisorOwnedFd(result.getFdOrThrow("acquire supervisor descriptor"), engine.fileSystem))
                    } else {
                        Denied(NativeConstants.EPERM)
                    }
            }
    }
}
