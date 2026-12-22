package io.mazewall.enforcer.api

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus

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
