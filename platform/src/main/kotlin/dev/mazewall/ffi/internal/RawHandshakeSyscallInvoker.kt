package dev.mazewall.ffi.internal

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/**
 * Raw allocation-free FFM downcall helpers for the Two-Step TSYNC handshake.
 *
 * Kept separate from [SyscallInvoker] so it stays within the 30-function detekt limit.
 */
@MazewallInternal
public object RawHandshakeSyscallInvoker {
    public fun criticalSyscall3Raw(
        handle: MethodHandle,
        capturedState: MemorySegment,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
    ): Long = handle.invokeExact(capturedState, nr, a1, a2, a3) as Long

    public fun rawSyscall6(
        handle: MethodHandle,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
        a4: Long,
        a5: Long,
        a6: Long,
    ): Long = handle.invokeExact(nr, a1, a2, a3, a4, a5, a6) as Long
}
