package dev.mazewall.ffi.enforcer.networking

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.networking.NativeDescriptorInputStream
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor

internal class SupervisorSocketInputStream(
    socketFd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    arena: NativeArena,
) : NativeDescriptorInputStream(socketFd, arena, "supervisor socket")
