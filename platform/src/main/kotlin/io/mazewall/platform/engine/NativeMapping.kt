package io.mazewall.platform.engine

import io.mazewall.platform.engine.LinuxNative.SyscallResult
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.MmapFlags
import io.mazewall.platform.lifecycle.MmapProt
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall

/** Owns one mmap/munmap pair. Failed munmap stays mapped for a later close. */
@MazewallInternal
public class NativeMapping(
    private val native: RawSyscallOperations,
    public val address: Long,
    public val length: Long,
) : AutoCloseable {
    private var unmapped = false

    @Synchronized
    override fun close() {
        if (unmapped) return
        val nr = Syscall.MUNMAP.numberFor(Arch.current()).toLong()
        when (val result = native.syscall(nr, NativeArg.LongArg(address), NativeArg.LongArg(length))) {
            is SyscallResult.Success -> unmapped = true
            is SyscallResult.Error -> result.throwErrno("munmap")
        }
    }

    public companion object {
        public fun map(
            native: RawSyscallOperations,
            fd: Int,
            length: Long,
            protection: Int,
            offset: Long,
            flags: Int = MAP_SHARED,
        ): NativeMapping {
            val nr = Syscall.MMAP.numberFor(Arch.current()).toLong()
            val result = native.syscall(
                nr,
                NativeArg.LongArg(0),
                NativeArg.LongArg(length),
                NativeArg.LongArg(protection.toLong()),
                NativeArg.LongArg(flags.toLong()),
                NativeArg.LongArg(fd.toLong()),
                NativeArg.LongArg(offset),
            )
            val address = when (result) {
                is SyscallResult.Success -> result.value.also { check(it != 0L) { "mmap returned NULL" } }
                is SyscallResult.Error -> result.throwErrno("mmap")
            }
            return NativeMapping(native, address, length)
        }

        private const val MAP_SHARED = 1
    }
}

@MazewallInternal
public fun NativeEngine.mapMemory(
    length: Long,
    prot: MmapProt,
    flags: MmapFlags,
    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    offset: Long = 0L,
    addr: Long = 0L,
): NativeMapping {
    val result = fileSystem.mmap(addr, length, prot, flags, fd, offset)
    val address = when (result) {
        is SyscallResult.Success -> result.value.also { check(it != 0L) { "mmap returned NULL" } }
        is SyscallResult.Error -> result.throwErrno("mmap")
    }
    return NativeMapping(raw, address, length)
}
