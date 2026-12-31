package dev.mazewall.profiler.internal

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.networking.NativeDescriptorInputStream
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor

internal class NativeSocketInputStream(
    socketFd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    arena: NativeArena,
    memory: NativeMemory,
) : NativeDescriptorInputStream(socketFd, arena, "native socket", memory)
