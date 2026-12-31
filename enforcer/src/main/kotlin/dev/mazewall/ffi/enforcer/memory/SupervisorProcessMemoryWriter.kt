package dev.mazewall.ffi.enforcer.memory

import dev.mazewall.ffi.memory.IovecSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout

/**
 * Shared utility for writing memory to remote processes/threads using process_vm_writev.
 */
internal object SupervisorProcessMemoryWriter {
    context(arena: NativeArena, engine: NativeEngine)
    public fun writeBytes(
        tid: Tid,
        remoteAddr: Long,
        bytes: ByteArray,
    ): Boolean {
        if (remoteAddr == 0L || bytes.isEmpty()) return false
        val localBuf = arena.allocate(bytes.size.toLong())
        MemorySegment.copy(bytes, 0, localBuf.unwrap, ValueLayout.JAVA_BYTE, 0L, bytes.size)

        val localIov = with(arena) { IovecSegment.allocate() }
        localIov.setIovBase(localBuf.unwrap)
        localIov.setIovLen(bytes.size.toLong())

        val remoteIov = with(arena) { IovecSegment.allocate() }
        remoteIov.setIovBase(MemorySegment.ofAddress(remoteAddr))
        remoteIov.setIovLen(bytes.size.toLong())

        var res: LinuxNative.SyscallResult<Long, *>
        do {
            res = engine.memory.processVmWritev(Pid(tid.value), localIov.managed, 1, remoteIov.managed, 1, 0)
        } while (res is LinuxNative.SyscallResult.Error && res.errno == dev.mazewall.ffi.NativeConstants.EINTR)
        return res is LinuxNative.SyscallResult.Success && res.value == bytes.size.toLong()
    }
}
