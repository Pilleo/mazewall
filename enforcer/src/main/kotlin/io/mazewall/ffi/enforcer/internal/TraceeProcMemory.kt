package io.mazewall.ffi.enforcer.internal

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.IovecSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.unwrap
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.Pid
import java.lang.foreign.MemorySegment

/** Kernel-atomic tracee memory read via process_vm_readv (no FOLL_FORCE /proc/<tid>/mem bypass). */
internal class TraceeProcMemory(
    private val engine: NativeEngine,
) {
    context(arena: NativeArena)
    fun read(
        tid: Int,
        address: Long,
        length: Int,
    ): LinuxNative.SyscallResult<ByteArray, LinuxNative.SyscallHandledState.Unhandled> {
        require(length in 1..MAX_READ_BYTES)
        val localBuf = arena.allocate(length.toLong())
        val localIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
        localIov.setIovBase(localBuf.unwrap)
        localIov.setIovLen(length.toLong())
        val remoteIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
        remoteIov.setIovBase(MemorySegment.ofAddress(address))
        remoteIov.setIovLen(length.toLong())
        return when (
            val result = engine.memory.processVmReadv(
                Pid(tid),
                localIov.managed,
                1,
                remoteIov.managed,
                1,
                0,
            )
        ) {
            is LinuxNative.SyscallResult.Error -> LinuxNative.SyscallResult.Error(result.errno, -1L)
            is LinuxNative.SyscallResult.Success -> {
                check(result.value in 0..length.toLong())
                val bytes = ByteArray(result.value.toInt())
                ManagedSegment.copy(localBuf, 0, bytes, 0, bytes.size)
                LinuxNative.SyscallResult.Success(bytes)
            }
        }
    }

    private companion object {
        const val MAX_READ_BYTES = 4096
    }
}
