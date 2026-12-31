package dev.mazewall.profiler.internal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.internal.engine.SubprocessSocketInspector
import dev.mazewall.profiler.internal.engine.toObservedTransportProtocol

/**
 * Local in-process socket protocol inspection and external-child `execve` stack attribution
 * helpers for [ProfilerTraceListener].
 */
internal object TraceAttributionHelpers {
    private val processSpawnMethods = setOf("forkAndExec", "start", "<init>")

    // SUPPRESSION-RATIONALE: [observer-boundary] Mock engines or restricted kernels may reject pidfd_getfd; fall back to BobCompiler per-TID inference.
    @Suppress("TooGenericExceptionCaught")
    fun inspectLocalConnectProtocol(
        native: NativeEngine,
        rawSockFd: Int?,
    ): ObservedTransportProtocol? {
        if (rawSockFd == null || rawSockFd < 0) return null
        return try {
            val selfPid = Pid(ProcessHandle.current().pid().toInt())
            val pidfdRes = native.process.pidfdOpen(selfPid, 0)
            if (pidfdRes !is LinuxNative.SyscallResult.Success) return null
            val pidfd = pidfdRes.takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
            inspectViaPidfd(native, pidfd, rawSockFd)
        } catch (_: Exception) {
            null
        }
    }

    private fun inspectViaPidfd(
        native: NativeEngine,
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
        rawSockFd: Int,
    ): ObservedTransportProtocol? {
        try {
            val dupRes = native.process.pidfdGetFd(pidfd, rawSockFd, 0)
            if (dupRes !is LinuxNative.SyscallResult.Success) return null
            val dupFd = dupRes.takeDescriptorReceipt().consume(FileDescriptorRole.Generic)
            return inspectDupSocket(native, dupFd)
        } finally {
            if (pidfd.isLiveForIo()) {
                pidfd.close(native.fileSystem)
            }
        }
    }

    private fun inspectDupSocket(
        native: NativeEngine,
        dupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
    ): ObservedTransportProtocol? {
        try {
            return NativeArena.ofConfined().use { arena ->
                val domain = readSocketIntOption(native, arena, dupFd, NativeConstants.SO_DOMAIN)
                val type = readSocketIntOption(native, arena, dupFd, NativeConstants.SO_TYPE)
                val protocol = readSocketIntOption(native, arena, dupFd, NativeConstants.SO_PROTOCOL)
                SubprocessSocketInspector.classifySocket(domain, type, protocol).toObservedTransportProtocol()
            }
        } finally {
            if (dupFd.isLiveForIo()) {
                dupFd.close(native.fileSystem)
            }
        }
    }

    private fun readSocketIntOption(
        native: NativeEngine,
        arena: NativeArena,
        sockFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
        optname: Int,
    ): Int? {
        val optval = arena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
        val optlen = arena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
        optlen.writeInt(0L, Int.SIZE_BYTES)
        val res = native.networking.getsockopt(sockFd, NativeConstants.SOL_SOCKET, optname, optval, optlen)
        return if (res is LinuxNative.SyscallResult.Success && optlen.readInt(0L) >= Int.SIZE_BYTES) {
            optval.readInt(0L)
        } else {
            null
        }
    }

    /**
     * Never touch `/proc` from inside `ProfilerTraceListener`: the listener thread runs under
     * the process-wide `TSYNC` `USER_NOTIF` filter, so `openat`/`stat` on `/proc` self-deadlocks
     * the synchronous ACK loop.
     */
    fun findProcessForkAndExecStack(): Array<StackTraceElement>? {
        val candidates =
            Thread.getAllStackTraces().values.filter { stack ->
                stack.any { frame ->
                    frame.className == "java.lang.ProcessImpl" &&
                        frame.methodName in processSpawnMethods
                }
            }
        return candidates.firstOrNull { stack -> stack.any { !it.className.startsWith("java.") && !it.className.startsWith("jdk.") } }
            ?: candidates.firstOrNull()
    }
}
