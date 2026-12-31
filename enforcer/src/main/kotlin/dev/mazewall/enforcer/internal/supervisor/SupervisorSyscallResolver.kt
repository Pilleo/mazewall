package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

/** Maps an audited syscall number to its policy identity without inventing a fallback. */
internal object SupervisorSyscallResolver {
    fun resolve(
        number: Int,
        arch: Arch,
    ): SupervisorSyscallResolution =
        Syscall
            .fromNumber(arch, number)
            ?.let(SupervisorSyscallResolution::Known)
            ?: SupervisorSyscallResolution.Unknown(SyscallNumber(number), arch)
}

internal sealed interface SupervisorSyscallResolution {
    data class Known(
        val syscall: Syscall,
    ) : SupervisorSyscallResolution

    data class Unknown(
        val number: SyscallNumber,
        val arch: Arch,
    ) : SupervisorSyscallResolution
}
