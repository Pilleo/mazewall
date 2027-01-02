package dev.mazewall.platform.engine


import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand


import dev.mazewall.platform.fd.FdOwnership


import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.engine.LinuxNative.SyscallHandledState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FdState
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.seccomp.BpfInstruction

private const val HANDSHAKE_SEGMENT_MIN_BYTES = 24L
private const val HANDSHAKE_ALIGN_MASK = 7L
private const val HANDSHAKE_RESULT_OFFSET = 0L
private const val HANDSHAKE_ERRNO_OFFSET = 8L
private const val HANDSHAKE_GATE_OFFSET = 12L

/**
 * Interface for Linux native system calls and utility functions.
 * Decoupling this allows for mocking and fault injection in tests.
 *
 * DESIGN INVARIANT: This interface is decoupled from FFM implicit Arenas and
 * the `nativeScope` utility. To enable zero-allocation execution and clear memory
 * boundaries, methods requiring off-heap memory accept pre-allocated [ManagedSegment]
 * parameters exclusively. Callers are responsible for managing the lifecycles of their
 * own transient arenas (e.g., using iteration-level scopes in high-throughput reactor loops).
 */
@MazewallInternal
public interface NativeEngine {    public val fileSystem: NativeFileSystem
    public val networking: NativeNetworking
    public val process: NativeProcess
    public val memory: NativeMemory
    public val raw: RawSyscallOperations
    public val bpf: NativeBpf get() = raw.asBpf()
    public val subprocess: NativeSubprocess get() = UnsupportedNativeSubprocess

    /** Kernel-backed liveness probe kept behind the native facade. */
    public fun isDescriptorLive(fd: Int): Boolean =
        fd >= 0 &&
            raw.fcntl(
                FileDescriptor.generic(fd),
                dev.mazewall.ffi.NativeConstants.F_GETFD,
                0L,
            ) is SyscallResult.Success
}

/**
 * Interface for raw Linux system calls and low-level I/O operations.
 * Use with caution: these methods bypass high-level domain abstractions and
 * are intended for use only by core enforcer logic or specialized low-level components.
 */
@MazewallInternal
public interface RawSyscallOperations {    public fun syscall(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
        a2: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
        a3: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
        a4: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
        a5: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
        a6: dev.mazewall.platform.syscall.NativeArg = dev.mazewall.platform.syscall.NativeArg.LongArg(0L),
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun syscall4(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun <P : dev.mazewall.ffi.IoctlPayload> ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        command: IoctlCommand<P>,
        arg: dev.mazewall.ffi.TypedSegment<P>,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> = ioctl(fd, command.code, arg.segment)

    public fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun fcntl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        cmd: Int,
        arg: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun poll(
        fds: ManagedSegment,
        nfds: Long,
        timeout: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    /**
     * Executes `seccomp(NEW_LISTENER)` followed immediately by a BPF-bypassed `futex` wait loop
     * without allocating or minting descriptor tokens while HotSpot may be entering a safepoint.
     *
     * Off-heap [handshakeSegment] layout (`>= 24` bytes, 8-byte aligned):
     * - offset `0L` (`JAVA_LONG`): raw result (`>= 0` listener FD, `-1L` on error; init `Long.MIN_VALUE`)
     * - offset `8L` (`JAVA_INT`): captured `errno` (init `0`)
     * - offset `12L` (`JAVA_INT`): futex `gateWord`
     */
    public fun seccompNewListenerAndWaitGate(
        seccompNr: Long,
        mode: Long,
        flags: Long,
        progAddr: Long,
        futexNr: Long,
        handshakeSegment: ManagedSegment,
        futexWaitOp: Long,
        futexExpectedVal: Long,
        futexBitset: Long,
    ) {
        require(handshakeSegment.byteSize() >= HANDSHAKE_SEGMENT_MIN_BYTES) {
            "handshakeSegment must be at least $HANDSHAKE_SEGMENT_MIN_BYTES bytes"
        }
        require((handshakeSegment.address() and HANDSHAKE_ALIGN_MASK) == 0L) {
            "handshakeSegment address must be 8-byte aligned"
        }
        require(!Thread.currentThread().isVirtual) {
            "Two-step TSYNC seccomp installation must execute on a platform thread"
        }
        val modeArg = NativeArg.LongArg(mode)
        val flagsArg = NativeArg.LongArg(flags)
        val progArg = NativeArg.LongArg(progAddr)
        var res: Long
        var err: Int
        do {
            when (val callRes = syscall(seccompNr, modeArg, flagsArg, progArg)) {
                is SyscallResult.Success -> {
                    res = callRes.value
                    err = 0
                }
                is SyscallResult.Error -> {
                    res = -1L
                    err = callRes.errno
                }
            }
        } while (res < 0L && err == NativeConstants.EINTR)
        handshakeSegment.writeInt(HANDSHAKE_ERRNO_OFFSET, err)
        handshakeSegment.writeLongRelease(HANDSHAKE_RESULT_OFFSET, res)
        if (res < 0L) return
        val gateAddr = NativeArg.LongArg(handshakeSegment.address() + HANDSHAKE_GATE_OFFSET)
        val waitOpArg = NativeArg.LongArg(futexWaitOp)
        val expectedArg = NativeArg.LongArg(futexExpectedVal)
        val bitsetArg = NativeArg.LongArg(futexBitset)
        val expectedInt = futexExpectedVal.toInt()
        do {
            val _ = syscall(futexNr, gateAddr, waitOpArg, expectedArg, NativeArg.NullArg, NativeArg.NullArg, bitsetArg)
        } while (handshakeSegment.readIntAcquire(HANDSHAKE_GATE_OFFSET) == expectedInt)
    }

    /** Adopts a raw seccomp listener FD acquired out-of-band (off-heap handshake or `/proc/self/fd` rescue). */
    public fun adoptSeccompListenerFd(fd: Int): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        require(fd >= 0) { "Invalid seccomp listener fd: $fd" }
        return NativeDescriptorReceipt.acquired(fd).consume(FileDescriptorRole.SeccompNotif)
    }
}

@MazewallInternal
public interface NativeFileSystem {    /** Optional capability; unsupported engines must not silently retain inherited access ACLs. */
    public fun removeExtendedAttribute(
        path: ManagedSegment,
        name: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /** Queries the byte size of an extended attribute without following symlinks (`lgetxattr(path, name, NULL, 0)`). */
    public fun getExtendedAttributeSize(
        path: ManagedSegment,
        name: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun open(
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> = open(path, flags, 0)

    public fun open(
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> = openat(dirfd, path, flags, 0)

    public fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun openat2(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        how: ManagedSegment,
        size: Long = 24L,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun readlink(
        path: ManagedSegment,
        buf: ManagedSegment,
        bufsiz: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun fstat(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statBuf: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /** Queries mount flags and filesystem statistics for an open descriptor via `fstatvfs(3)`. */
    public fun fstatvfs(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statvfsBuf: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /**
     * Creates an anonymous memory file descriptor via `memfd_create(2)`.
     * On pre-6.3 kernels where `MFD_NOEXEC_SEAL` fails with `EINVAL`, implementations may fall
     * back only to `MFD_CLOEXEC | MFD_ALLOW_SEALING` (omitting `MFD_NOEXEC_SEAL` and without
     * applying `F_SEAL_EXEC` before the caller populates the descriptor), never downgrading
     * write/shrink/grow/seal immutability guarantees.
     */
    public fun memfdCreate(
        name: String,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /** Applies [seals] (`F_SEAL_*`) to a sealable descriptor via `fcntl(F_ADD_SEALS)`. */
    public fun fcntlAddSeals(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        seals: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /** Queries applied `F_SEAL_*` flags on [fd] via `fcntl(F_GET_SEALS)`. */
    public fun fcntlGetSeals(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    /** Resizes the open file referenced by [fd] to [length] bytes via `ftruncate(2)`. */
    public fun ftruncate(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        length: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun mmap(
        addr: Long,
        length: Long,
        prot: dev.mazewall.platform.lifecycle.MmapProt,
        flags: dev.mazewall.platform.lifecycle.MmapFlags,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        offset: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    /** Prepare first, then atomically claim the generation before any close attempt; never restore it. */
    public fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): SyscallResult<Long, SyscallHandledState.Unhandled>
}

@MazewallInternal
public interface NativeNetworking {    public fun socketpair(
        domain: Int,
        type: Int,
        protocol: Int,
        sv: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun socket(
        domain: Int,
        type: Int,
        protocol: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun bind(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun listen(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        backlog: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun accept(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun accept4(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun connect(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun sendmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun recvmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        len: Long,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun getsockopt(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getpeername(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getsockname(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun shutdown(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        how: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)
}

@MazewallInternal
public interface NativeProcess {    public fun gettid(): dev.mazewall.platform.lifecycle.Tid

    public fun setOpenFileLimit(
        soft: Long,
        hard: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun disableCoreDumps(): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getOpenFileLimit(
        softAndHardOut: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun prctl(command: dev.mazewall.platform.syscall.PrctlCommand): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun pidfdOpen(
        pid: dev.mazewall.platform.lifecycle.Pid,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun pidfdGetFd(
        pidfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        targetFd: Int,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun archPrctl(code: Int, addr: Long): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun archPrctl(code: Int, addr: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun kill(
        pidOrNegPgid: Int,
        signal: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getpgid(pid: Int): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getpgrp(): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun getppid(): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)
}

@MazewallInternal
public interface NativeMemory {    public fun processVmReadv(
        pid: dev.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun processVmWritev(
        pid: dev.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun pread(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
        offset: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun writev(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        iov: ManagedSegment,
        iovcnt: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled> =
        SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    public context(arena: NativeArena)
    fun newSockFProg(
        filters: List<BpfInstruction>,
    ): ManagedSegment
}
