package dev.mazewall.ffi.enforcer

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStatus

/** Allocates a BPF program only for the synchronous kernel operation that consumes it. */
internal object ScopedBpfProgram {
    inline fun <T> withProgram(
        program: BpfProgram<BpfStatus.Verified>,
        native: NativeEngine,
        block: (ManagedSegment) -> T,
    ): T =
        NativeArena.ofConfined().use { arena ->
            block(with(arena) { native.memory.newSockFProg(program.instructions) })
        }
}
