package dev.mazewall.profiler.internal.engine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import java.util.concurrent.CompletableFuture

/** Synchronous scripted readers are safe only in host tests, never in the production reactor. */
internal fun directProfilerPreparation(reader: ProfilerMemoryReader): ProfilerPreparation =
    ProfilerPreparation { notification, name ->
    val future = CompletableFuture<SyscallEvent<SyscallEventState.Resolved>>()
    try {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                future.complete(
                    SyscallPathResolver(reader, SessionEventLedger()).resolve(
                        SyscallEvent<SyscallEventState.Raw>(
                        Tid(notification.pid),
                        name,
                        notification.args.toList(),
                    ),
                    ),
                )
            }
        }
    } catch (failure: Exception) {
        future.completeExceptionally(failure)
    }
    object : ProfilerPreparationJob {
        override val result = future

        override fun retire() {
            result.cancel(false)
        }
    }
}
