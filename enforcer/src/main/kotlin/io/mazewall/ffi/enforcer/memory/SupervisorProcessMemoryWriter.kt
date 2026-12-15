package io.mazewall.ffi.enforcer.memory

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.IovecSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.unwrap
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout

/**
 * Shared utility for writing memory to remote processes/threads using process_vm_writev.
 */
internal object SupervisorProcessMemoryWriter {
    context(arena: NativeArena)
    public fun writeBytes(
        tid: Tid,
        remoteAddr: Long,
        bytes: ByteArray,
    ): Boolean {
        if (remoteAddr == 0L || bytes.isEmpty()) return false
        val localBuf = arena.allocate(bytes.size.toLong())
        MemorySegment.copy(bytes, 0, localBuf.unwrap, ValueLayout.JAVA_BYTE, 0L, bytes.size)

        val localIov = IovecSegment(arena.allocate(Layouts.IOVEC).unwrap)
        localIov.setIovBase(localBuf.unwrap)
        localIov.setIovLen(bytes.size.toLong())

        val remoteIov = IovecSegment(arena.allocate(Layouts.IOVEC).unwrap)
        remoteIov.setIovBase(MemorySegment.ofAddress(remoteAddr))
        remoteIov.setIovLen(bytes.size.toLong())

        var res: LinuxNative.SyscallResult<Long, *>
        while (true) {
            res = LinuxNative.memory.processVmWritev(Pid(tid.value), ConfinedSegment(localIov.segment), 1, ConfinedSegment(remoteIov.segment), 1, 0)
            if (res is LinuxNative.SyscallResult.Error && res.errno == io.mazewall.ffi.NativeConstants.EINTR) {
                continue
            }
            break
        }
        return res is LinuxNative.SyscallResult.Success && res.value == bytes.size.toLong()
    }
}
