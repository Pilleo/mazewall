package dev.mazewall.profiler.internal.engine

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import java.util.concurrent.CompletableFuture

/** Heap-only preparation submitted without doing remote-memory or filesystem I/O on the reactor. */
internal fun interface ProfilerPreparation {
    fun submit(
        notification: SeccompNotification,
        syscallName: String,
    ): ProfilerPreparationJob
}

/** Owns one preparation request; cancellation revokes publication and terminates its active helper. */
internal interface ProfilerPreparationJob : Retireable {
    val result: CompletableFuture<SyscallEvent<SyscallEventState.Resolved>>
}
