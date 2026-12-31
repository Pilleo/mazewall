package dev.mazewall.ffi.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SockFilterSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles

@MazewallInternal
public object MemorySyscallInvoker {
    public fun processVmReadv(
        handle: MethodHandle,
        pid: Int,
        localIov: MemorySegment,
        liovcnt: Long,
        remoteIov: MemorySegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, pid, localIov, liovcnt, remoteIov, riovcnt, flags) as Long }

    public fun processVmWritev(
        handle: MethodHandle,
        pid: Int,
        localIov: MemorySegment,
        liovcnt: Long,
        remoteIov: MemorySegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, pid, localIov, liovcnt, remoteIov, riovcnt, flags) as Long }

    public fun read(
        handle: MethodHandle,
        fd: Int,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, fd, buf, count) as Long }

    public fun write(
        handle: MethodHandle,
        fd: Int,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, fd, buf, count) as Long }

    public fun writev(
        handle: MethodHandle,
        fd: Int,
        iov: MemorySegment,
        iovcnt: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, fd, iov, iovcnt) as Long }

    public fun strerrorR(
        handle: MethodHandle,
        errno: Int,
        buffer: MemorySegment,
        bufferSize: Long,
    ): Int = handle.invokeExact(errno, buffer, bufferSize) as Int
}

@MazewallInternal
public object RealNativeMemory : NativeMemory {
    private val PROCESS_VM_READV: MethodHandle =
        RealNativeHelper.downcall(
            "process_vm_readv",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val PROCESS_VM_WRITEV: MethodHandle =
        RealNativeHelper.downcall(
            "process_vm_writev",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val READ: MethodHandle =
        RealNativeHelper.downcall(
            "read",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val WRITE: MethodHandle =
        RealNativeHelper.downcall(
            "write",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val WRITEV: MethodHandle =
        RealNativeHelper.downcall(
            "writev",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )

    override fun processVmReadv(
        pid: Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(localIov, liovcnt, Layouts.IOVEC.byteSize())
        NativeTransfer.elements(remoteIov, riovcnt, Layouts.IOVEC.byteSize())
        return MemorySyscallInvoker.processVmReadv(
            PROCESS_VM_READV,
            pid.value,
            localIov.native,
            liovcnt,
            remoteIov.native,
            riovcnt,
            flags,
        )
    }

    override fun processVmWritev(
        pid: Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(localIov, liovcnt, Layouts.IOVEC.byteSize())
        NativeTransfer.elements(remoteIov, riovcnt, Layouts.IOVEC.byteSize())
        return MemorySyscallInvoker.processVmWritev(
            PROCESS_VM_WRITEV,
            pid.value,
            localIov.native,
            liovcnt,
            remoteIov.native,
            riovcnt,
            flags,
        )
    }

    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, count, writable = true)
        fd.ebadfUnlessLive()?.let { return it }
        return MemorySyscallInvoker.read(READ, fd.value, buf.native, count)
    }

    override fun pread(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
        offset: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, count, writable = true)
        require(offset >= 0L) { "pread offset must be non-negative: $offset" }
        fd.ebadfUnlessLive()?.let { return it }
        val nr = Arch.current()[Syscall.PREAD64].toLong()
        return RealNativeEngine.syscall4(
            nr,
            NativeArg.FdArg(fd),
            NativeArg.MemoryArg(buf),
            NativeArg.LongArg(count),
            NativeArg.LongArg(offset),
        )
    }

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, count)
        fd.ebadfUnlessLive()?.let { return it }
        return MemorySyscallInvoker.write(WRITE, fd.value, buf.native, count)
    }

    override fun writev(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        iov: ManagedSegment,
        iovcnt: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        require(iovcnt >= 0) { "writev iovcnt must be non-negative: $iovcnt" }
        NativeTransfer.elements(iov, iovcnt.toLong(), Layouts.IOVEC.byteSize())
        fd.ebadfUnlessLive()?.let { return it }
        return MemorySyscallInvoker.writev(WRITEV, fd.value, iov.native, iovcnt)
    }

    context(arena: NativeArena)
    override fun newSockFProg(filters: List<BpfInstruction>): ManagedSegment = with(arena.arena) { SockFilterSegment.packProgram(filters) }
}

@MazewallInternal
public object RealNativeHelper {
    private val linker: Linker = Linker.nativeLinker()
    private val stdlib: SymbolLookup = linker.defaultLookup()
    private const val STRERROR_MAX_BYTES = 1024L
    private val strerrorRCache = java.util.concurrent.ConcurrentHashMap<Int, String>()
    private val strerrorRHandle: MethodHandle? by lazy {
        val symbol = stdlib.find("__xpg_strerror_r").orElse(null)
            ?: stdlib.find("strerror_r").orElse(null)
            ?: return@lazy null
        linker.downcallHandle(
            symbol,
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
        )
    }

    /** Thread-safe, cached XSI `strerror_r` lookup (glibc `__xpg_strerror_r` or musl `strerror_r`). */
    public fun strerrorR(errno: Int): String? {
        strerrorRCache[errno]?.let { return it }
        val handle = strerrorRHandle ?: return null
        val text =
            NativeArena.ofConfined().use { arena ->
                val buffer = arena.arena.allocate(STRERROR_MAX_BYTES)
                val status = MemorySyscallInvoker.strerrorR(handle, errno, buffer, STRERROR_MAX_BYTES)
                if (status == 0) buffer.getString(0L) else null
            }
        return text?.also { strerrorRCache.putIfAbsent(errno, it) }
    }

    public fun result(
        ret: Long,
        errno: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        if (ret < 0) {
            LinuxNative.SyscallResult.Error(errno, ret)
        } else {
            LinuxNative.SyscallResult.Success(ret)
        }

    public fun downcall(
        name: String,
        fd: FunctionDescriptor,
        vararg options: Linker.Option,
    ): MethodHandle {
        val symbol = stdlib.find(name).orElse(null)
        if (symbol != null) {
            return linker.downcallHandle(symbol, fd, *options)
        }
        val expectedType = linker.downcallHandle(fd, *options).type().dropParameterTypes(0, 1)
        val ex = UnsupportedOperationException("Symbol $name not found in libc")
        val throwingHandle =
            MethodHandles.insertArguments(
                MethodHandles.throwException(expectedType.returnType(), UnsupportedOperationException::class.java),
                0,
                ex,
            )
        return MethodHandles.dropArguments(throwingHandle, 0, expectedType.parameterList())
    }
}
