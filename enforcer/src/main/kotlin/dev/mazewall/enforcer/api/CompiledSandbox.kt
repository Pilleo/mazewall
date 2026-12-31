package dev.mazewall.enforcer.api

import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStatus

/**
 * A compiled security policy, ready to be installed in the kernel.
 *
 * It contains the original [PolicyDefinition] and the generated BPF artifacts.
 *
 * @param S The [PolicyScope] (ProcessWideSafe or ThreadLocalOnly).
 * @property definition The original [PolicyDefinition] that was compiled.
 * @property program The verified BPF program generated from [definition].
 */
internal data class CompiledSandbox<out S : PolicyScope>(
    public val definition: PolicyDefinition<S>,
    public val program: BpfProgram<BpfStatus.Verified>,
) {
    public val compiledFilters: List<BpfInstruction> get() = program.instructions
}
