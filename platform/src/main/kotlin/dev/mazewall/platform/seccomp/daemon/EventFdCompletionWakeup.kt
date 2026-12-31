package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.recordDescriptorAcquisition
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg

/**
 * Session-owned Linux eventfd used to wake the daemon reactor after off-reactor preparation.
 * The counter coalesces repeated completions; the reactor drains it before inspecting pending work.
 */
@MazewallInternal
public sealed interface SessionRetirement {
    public data object Complete : SessionRetirement

    public data object Pending : SessionRetirement

    public data class Unknown(
        val failure: Throwable,
    ) : SessionRetirement
}

@MazewallInternal
public interface SessionCompletionWakeup :
    NotificationCompletionWakeup,
    Retireable {
    public val pollFd: Int

    public fun drain()

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Default conservatively preserves any unknown retire failure.
    @Suppress("TooGenericExceptionCaught")
    public fun retireWithStatus(): SessionRetirement =
        try {
            retire()
            SessionRetirement.Complete
        } catch (failure: Error) {
            throw failure
        } catch (failure: Exception) {
            SessionRetirement.Unknown(failure)
        }
}

@MazewallInternal
public class EventFdCompletionWakeup private constructor(
    private val engine: NativeEngine,
    private val fd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
    private val arena: NativeArena,
    private val writeBuffer: ManagedSegment,
    private val readBuffer: ManagedSegment,
) : SessionCompletionWakeup {
    private sealed interface State {
        data object Open : State

        data object Closing : State

        data object InFlight : State

        data object Complete : State

        data class Unknown(
            val failure: Throwable,
        ) : State
    }

    private val gate = Any()
    private var state: State = State.Open
    private var users = 0

    init {
        writeBuffer.writeLong(0L, 1L)
    }

    override val pollFd: Int get() = fd.value

    override fun signal() {
        if (!enter()) return
        try {
            while (true) {
                when (val result = engine.memory.write(fd, writeBuffer, COUNTER_BYTES)) {
                    is LinuxNative.SyscallResult.Success -> {
                        check(result.value == COUNTER_BYTES) {
                            "eventfd completion signal short write: ${result.value}"
                        }
                        return
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno == NativeConstants.EINTR) continue
                        if (result.errno != NativeConstants.EAGAIN) result.throwErrno("eventfd completion signal")
                        return
                    }
                }
            }
        } finally {
            leave()
        }
    }

    override fun drain() {
        if (!enter()) return
        try {
            while (true) {
                when (val result = engine.memory.read(fd, readBuffer, COUNTER_BYTES)) {
                    is LinuxNative.SyscallResult.Success -> {
                        check(result.value == COUNTER_BYTES) { "eventfd completion drain short read: ${result.value}" }
                        check(readBuffer.readLong(0L) > 0L) { "eventfd completion drain returned zero" }
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno == NativeConstants.EINTR) continue
                        if (result.errno == NativeConstants.EAGAIN) return
                        result.throwErrno("eventfd completion drain")
                    }
                }
            }
        } finally {
            leave()
        }
    }

    private fun enter(): Boolean =
        synchronized(gate) {
            if (state !is State.Open) return false
            users = Math.addExact(users, 1)
            true
        }

    private fun leave() {
        synchronized(gate) {
            check(users > 0)
            users--
        }
    }

    override fun retire() {
        when (val outcome = retireWithStatus()) {
            SessionRetirement.Complete -> Unit
            SessionRetirement.Pending -> error("eventfd completion close is pending")
            is SessionRetirement.Unknown -> throw outcome.failure
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain the exact dispatched close or arena failure before publication.
    @Suppress("TooGenericExceptionCaught")
    override fun retireWithStatus(): SessionRetirement {
        val prior = synchronized(gate) {
            when (val current = state) {
                State.Complete -> SessionRetirement.Complete
                is State.Unknown -> SessionRetirement.Unknown(current.failure)
                State.InFlight -> SessionRetirement.Pending
                State.Open, State.Closing -> {
                    state = State.Closing
                    if (users != 0) {
                        SessionRetirement.Pending
                    } else {
                        state = State.InFlight
                        null
                    }
                }
            }
        }
        if (prior != null) return prior
        return try {
            val retirement = ResourceRetirement()
            retirement.attempt { closeDescriptor(engine, fd) }
            retirement.attempt { arena.close() }
            retirement.finish()
            synchronized(gate) { state = State.Complete }
            SessionRetirement.Complete
        } catch (problem: Error) {
            synchronized(gate) { state = State.Unknown(problem) }
            throw problem
        } catch (problem: Exception) {
            synchronized(gate) { state = State.Unknown(problem) }
            SessionRetirement.Unknown(problem)
        }
    }

    public companion object {
        private const val COUNTER_BYTES = 8L
        private const val SYS_EVENTFD2_AMD64 = 290L
        private const val SYS_EVENTFD2_AARCH64 = 19L
        private const val EFD_NONBLOCK = NativeConstants.O_NONBLOCK
        private const val EFD_CLOEXEC = NativeConstants.O_CLOEXEC

        public fun create(
            engine: NativeEngine,
            allocateBuffer: (NativeArena) -> ManagedSegment = { it.allocate(COUNTER_BYTES) },
        ): EventFdCompletionWakeup {
            val syscallNumber = when (Arch.current()) {
                Arch.AMD64 -> SYS_EVENTFD2_AMD64
                Arch.AARCH64 -> SYS_EVENTFD2_AARCH64
            }
            val flags = EFD_NONBLOCK or EFD_CLOEXEC.toLong()
            val result = engine.raw
                .syscall(
                syscallNumber,
                NativeArg.LongArg(0L),
                NativeArg.LongArg(flags),
            ).recordDescriptorAcquisition()
            val fd = result.getFdOrThrow("eventfd2 completion wakeup", FileDescriptorRole.Generic)
            return ResourceRetirement.runWithRollback(
                action = {
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure via ResourceRetirement; otherwise owned by returned EventFdCompletionWakeup.
                    @Suppress("MissingUseCall")
                    val arena = NativeArena.ofShared()
                    ResourceRetirement.runWithRollback(
                        action = { EventFdCompletionWakeup(engine, fd, arena, allocateBuffer(arena), allocateBuffer(arena)) },
                        rollback = arena::close,
                    )
                },
                rollback = { closeDescriptor(engine, fd) },
            )
        }

        private fun closeDescriptor(
            engine: NativeEngine,
            fd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
        ) {
            when (val result = engine.fileSystem.close(fd)) {
                is LinuxNative.SyscallResult.Success -> fd.markClosed()
                is LinuxNative.SyscallResult.Error -> result.throwErrno("close eventfd completion wakeup")
            }
        }
    }
}
