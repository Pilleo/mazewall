package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import java.nio.charset.StandardCharsets

/** Shared UTF-8 `readlink(2)` helper reusing a caller-supplied output buffer. */
internal object ProcReadlink {
    fun read(
        native: NativeEngine,
        arena: NativeArena,
        path: String,
        linkBuf: ManagedSegment,
    ): String? {
        val pathSeg = arena.allocateFrom(path)
        val res = native.fileSystem.readlink(pathSeg, linkBuf, linkBuf.byteSize())
        if (res !is LinuxNative.SyscallResult.Success || res.value <= 0L) return null
        val n = res.value.toInt().coerceAtMost(linkBuf.byteSize().toInt())
        val out = ByteArray(n)
        ManagedSegment.copy(linkBuf, 0L, out, 0, n)
        return String(out, StandardCharsets.UTF_8)
    }
}
