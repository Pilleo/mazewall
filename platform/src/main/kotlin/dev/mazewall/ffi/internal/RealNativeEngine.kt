package dev.mazewall.ffi.internal

import dev.mazewall.ffi.LayoutValidator
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ErrnoSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.NativeStackContextProvider
import dev.mazewall.platform.engine.NativeStackContexts
import dev.mazewall.platform.engine.NativeSubprocess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.UnsupportedNativeStackContexts
import dev.mazewall.platform.engine.isBpfFdReturningCommand
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.fd.recordDescriptorAcquisition
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.ebadfUnlessLive
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle

/**
 * Real implementation of NativeEngine using FFM to call Linux system calls.
 *
 * DESIGN INVARIANT: This implementation is completely pure and allocation-free on the per-syscall
 * hot paths. It does not utilize [nativeScope] or create internal [java.lang.foreign.Arena] instances.
 * Captured error states are optimized using thread-local segments via [ErrnoSegment].
 */

@MazewallInternal
public object RealNativeEngine : NativeEngine, RawSyscallOperations, NativeStackContextProvider {
    override val stackContexts: NativeStackContexts = UnsupportedNativeStackContexts
    override val fileSystem: NativeFileSystem = RealNativeFileSystem
    override val networking: NativeNetworking = RealNativeNetworking
    override val process: NativeProcess = RealNativeProcess
    override val memory: NativeMemory = RealNativeMemory
    override val subprocess: NativeSubprocess = RealNativeSubprocess
    override val raw: RawSyscallOperations get() = this

    private val SYSCALL: MethodHandle =
        RealNativeHelper.downcall(
            "syscall",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(1),
            Linker.Option.captureCallState("errno"),
        )
    private val IOCTL_ADDR: MethodHandle =
        RealNativeHelper.downcall(
            "ioctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val IOCTL_LONG: MethodHandle =
        RealNativeHelper.downcall(
            "ioctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val FCNTL: MethodHandle =
        RealNativeHelper.downcall(
            "fcntl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val POLL: MethodHandle =
        RealNativeHelper.downcall(
            "poll",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val CRITICAL_SYSCALL3: MethodHandle =
        RealNativeHelper.downcall(
            "syscall",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(1),
            Linker.Option.critical(false),
            Linker.Option.captureCallState("errno"),
        )
    private val RAW_SYSCALL6: MethodHandle =
        RealNativeHelper.downcall(
            "syscall",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(1),
        )

    private const val HANDSHAKE_SEGMENT_BYTES = 24L
    private const val HANDSHAKE_ALIGN_MASK = 7L
    private const val RESULT_SLOT_OFFSET = 0L
    private const val ERRNO_SLOT_OFFSET = 8L
    private const val GATE_WORD_OFFSET = 12L
    private const val MAX_CONSECUTIVE_FUTEX_ERRORS = 64

    init {
        LayoutValidator.validate()
    }

    override fun syscall(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
        a5: dev.mazewall.platform.syscall.NativeArg,
        a6: dev.mazewall.platform.syscall.NativeArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        ebadfUnlessLive(a1, a2, a3, a4, a5, a6)?.let { return it }
        RawNativeTransfer.validate(nr, arrayOf(a1, a2, a3, a4, a5, a6))
        val arch = dev.mazewall.platform.syscall.Arch
            .current()
        val result = SyscallInvoker.syscall(
            SYSCALL,
            nr,
            a1.asLong,
            a2.asLong,
            a3.asLong,
            a4.asLong,
            a5.asLong,
            a6.asLong,
        )
        val createsDescriptor = isDescriptorCreatingSyscall(arch, nr, a1.asLong, a2.asLong, a3.asLong)
        return if (createsDescriptor) result.recordDescriptorAcquisition() else result
    }

    /** Zero-allocation fast path for internal wrappers that already validated bounds and FD liveness. */
    public fun invokeValidatedSyscall2(
        nr: Long,
        a1: Long,
        a2: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = SyscallInvoker.syscall(SYSCALL, nr, a1, a2, 0L, 0L, 0L, 0L)

    private fun isDescriptorCreatingSyscall(
        arch: dev.mazewall.platform.syscall.Arch,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
    ): Boolean {
        if (arch.isSimpleDescriptorCreatingSyscall(nr)) return true
        if (nr == arch[Syscall.BPF].toLong()) return isBpfFdReturningCommand(a1)

        val isDup = nr == arch[Syscall.FCNTL].toLong() && (a2 == NativeConstants.F_DUPFD.toLong() || a2 == NativeConstants.F_DUPFD_CLOEXEC.toLong())
        val isLandlockRuleset = nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR && a3 == 0L
        val isSeccompListener = nr == arch.seccompSyscallNumber.toLong() &&
            a1 == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
            a2 and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER != 0L

        return isDup || isLandlockRuleset || isSeccompListener
    }

    override fun syscall4(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        syscall(
        nr,
            a1,
            a2,
            a3,
            a4,
        dev.mazewall.platform.syscall.NativeArg
        .LongArg(0L),
            dev.mazewall.platform.syscall.NativeArg
            .LongArg(0L),
    )

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        NativeTransfer.ioctl(request, arg)
        return SyscallInvoker.ioctlAddr(IOCTL_ADDR, fd.value, request, arg.native)
    }

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.ioctlLong(IOCTL_LONG, fd.value, request, arg)
    }

    override fun fcntl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        cmd: Int,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        val result = SyscallInvoker.fcntl(FCNTL, fd.value, cmd, arg)
        return if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) result.recordDescriptorAcquisition() else result
    }

    override fun poll(
        fds: ManagedSegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(
            fds,
            nfds,
            dev.mazewall.ffi.Layouts.POLLFD
            .byteSize(),
                writable = true,
        )
        return SyscallInvoker.poll(POLL, fds.native, nfds, timeout)
    }

    override fun seccompNewListenerAndWaitGate(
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
        require(handshakeSegment.byteSize() >= HANDSHAKE_SEGMENT_BYTES) {
            "handshakeSegment must be at least $HANDSHAKE_SEGMENT_BYTES bytes"
        }
        require((handshakeSegment.address() and HANDSHAKE_ALIGN_MASK) == 0L) {
            "handshakeSegment address must be 8-byte aligned"
        }
        require(!Thread.currentThread().isVirtual) {
            "Two-step TSYNC seccomp installation must execute on a platform thread"
        }
        val gateAddr = handshakeSegment.address() + GATE_WORD_OFFSET
        val expectedInt = futexExpectedVal.toInt()
        // Caller (TwoStepTsyncInstaller.prewarmInstallerThread) warms this method to C2 Tier-4 so
        // criticalSyscall3Raw -> writeInt -> writeLongRelease -> rawSyscall6 runs with no C1/interpreter
        // safepoint poll between seccomp(NEW_LISTENER) returning and entering _thread_in_native futex sleep.
        val res =
            ErrnoSegment.withCapturedState { capturedState ->
                var callRes: Long
                var err: Int
                do {
                    callRes =
                        RawHandshakeSyscallInvoker.criticalSyscall3Raw(
                            CRITICAL_SYSCALL3,
                            capturedState.segment,
                            seccompNr,
                            mode,
                            flags,
                            progAddr,
                        )
                    err = if (callRes < 0L) capturedState.getErrno() else 0
                } while (callRes < 0L && err == NativeConstants.EINTR)
                handshakeSegment.writeInt(ERRNO_SLOT_OFFSET, err)
                handshakeSegment.writeLongRelease(RESULT_SLOT_OFFSET, callRes)
                callRes
            }
        if (res < 0L) return
        var consecutiveErrors = 0
        do {
            val callRes =
                RawHandshakeSyscallInvoker.rawSyscall6(
                    RAW_SYSCALL6,
                    futexNr,
                    gateAddr,
                    futexWaitOp,
                    futexExpectedVal,
                    0L,
                    0L,
                    futexBitset,
                )
            if (callRes == -1L) {
                consecutiveErrors++
                if (consecutiveErrors >= MAX_CONSECUTIVE_FUTEX_ERRORS) {
                    // Break instead of throwing to preserve the zero-alloc/zero-safepoint CFG invariant
                    // verified by SeccompNewListenerGateTest; caller observes unchanged gate state.
                    break
                }
            } else {
                consecutiveErrors = 0
            }
        } while (handshakeSegment.readIntAcquire(GATE_WORD_OFFSET) == expectedInt)
    }

    override fun adoptSeccompListenerFd(fd: Int): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        require(fd >= 0) { "Invalid seccomp listener fd: $fd" }
        return NativeDescriptorReceipt.acquired(fd).consume(FileDescriptorRole.SeccompNotif)
    }
}

@MazewallInternal
public object RealNativeNetworking : NativeNetworking {
    private val SOCKETPAIR: MethodHandle =
        RealNativeHelper.downcall(
            "socketpair",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SOCKET: MethodHandle =
        RealNativeHelper.downcall(
            "socket",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val BIND: MethodHandle =
        RealNativeHelper.downcall(
            "bind",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val LISTEN: MethodHandle =
        RealNativeHelper.downcall(
            "listen",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val ACCEPT: MethodHandle =
        RealNativeHelper.downcall(
            "accept",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
            Linker.Option.captureCallState("errno"),
        )
    private val ACCEPT4: MethodHandle =
        RealNativeHelper.downcall(
            "accept4",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val CONNECT: MethodHandle =
        RealNativeHelper.downcall(
            "connect",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SENDMSG: MethodHandle =
        RealNativeHelper.downcall(
            "sendmsg",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val RECVMSG: MethodHandle =
        RealNativeHelper.downcall(
            "recvmsg",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val RECV: MethodHandle =
        RealNativeHelper.downcall(
            "recv",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val GETSOCKOPT: MethodHandle =
        RealNativeHelper.downcall(
            "getsockopt",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val GETPEERNAME: MethodHandle =
        RealNativeHelper.downcall(
            "getpeername",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val GETSOCKNAME: MethodHandle =
        RealNativeHelper.downcall(
            "getsockname",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SHUTDOWN: MethodHandle =
        RealNativeHelper.downcall(
            "shutdown",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )

    override fun socketpair(
        domain: Int,
        type: Int,
        protocol: Int,
        sv: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(sv, 2L * Int.SIZE_BYTES, writable = true)
        val result = SyscallInvoker.socketpair(SOCKETPAIR, domain, type, protocol, sv.native)
        if (result is LinuxNative.SyscallResult.Success) {
            val fd0 =
                dev.mazewall.platform.fd.NativeDescriptorReceipt
                    .acquired(sv.readInt(0))
            val fd1 =
                dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                    action = {
                        dev.mazewall.platform.fd.NativeDescriptorReceipt
                            .acquired(sv.readInt(Int.SIZE_BYTES.toLong()))
                    },
                    rollback = {
                        fd0
                            .consume(dev.mazewall.platform.fd.FileDescriptorRole.Generic)
                            .close(RealNativeFileSystem)
                    },
                )
            result.descriptorReceipts = listOf(fd0, fd1)
        }
        return result
    }

    override fun accept4(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.accept4(ACCEPT4, sockfd.value, addr.native, addrlen.native, flags).recordDescriptorAcquisition()
    }

    override fun socket(
        domain: Int,
        type: Int,
        protocol: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return SyscallInvoker.socket(SOCKET, domain, type, protocol).recordDescriptorAcquisition()
    }

    override fun bind(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(addr, addrlen.toLong())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.bind(BIND, sockfd.value, addr.native, addrlen)
    }

    override fun listen(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        backlog: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.listen(LISTEN, sockfd.value, backlog)
    }

    override fun accept(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.accept(ACCEPT, sockfd.value, addr.native, addrlen.native).recordDescriptorAcquisition()
    }

    override fun connect(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(addr, addrlen.toLong())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.connect(CONNECT, sockfd.value, addr.native, addrlen)
    }

    override fun sendmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(msg, Layouts.MSGHDR.byteSize())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.sendmsg(SENDMSG, sockfd.value, msg.native, flags)
    }

    override fun recvmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(msg, Layouts.MSGHDR.byteSize(), writable = true)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.recvmsg(RECVMSG, sockfd.value, msg.native, flags)
    }

    override fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, len, writable = true)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.recv(RECV, sockfd.value, buf.native, len, flags)
    }

    override fun getsockopt(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(optval, optlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getsockopt(GETSOCKOPT, sockfd.value, level, optname, optval.native, optlen.native)
    }

    override fun getpeername(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getpeername(GETPEERNAME, sockfd.value, addr.native, addrlen.native)
    }

    override fun getsockname(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getsockname(GETSOCKNAME, sockfd.value, addr.native, addrlen.native)
    }

    override fun shutdown(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        how: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.shutdown(SHUTDOWN, sockfd.value, how)
    }
}
