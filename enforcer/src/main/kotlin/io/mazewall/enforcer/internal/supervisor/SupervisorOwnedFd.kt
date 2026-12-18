package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole

/** Ownership originates only in a successful native descriptor-producing call. */
internal class SupervisorOwnedFd(
    val handle: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    private val fileSystem: NativeFileSystem,
) : AutoCloseable {
    /** A successful native acquisition must not leak if releasing its prerequisite fails. */
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Closes opened output descriptor if closing prerequisite descriptor or acquisition throws.
    fun produce(acquire: () -> SupervisorDescriptorResult): SupervisorDescriptorResult {
        var produced: SupervisorDescriptorResult? = null
        try {
            return use { acquire().also { result -> produced = result } }
        } catch (expectedAcquisitionFailure: Throwable) {
            val output = produced
            if (output is SupervisorDescriptorResult.Opened) output.descriptor.use { throw expectedAcquisitionFailure }
            throw expectedAcquisitionFailure
        }
    }

    override fun close() {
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
