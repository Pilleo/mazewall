package dev.mazewall.ffi.internal

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Closed set of primitive FFM value layouts used across `:platform` downcall descriptors.
 */
@MazewallInternal
public enum class DowncallLayout(
    public val token: String,
    public val cTypeName: String,
) {
    SHORT("JAVA_SHORT", "jshort"),
    INT("JAVA_INT", "jint"),
    LONG("JAVA_LONG", "jlong"),
    ADDRESS("ADDRESS", "void*"),
    ;

    public fun toValueLayout(): MemoryLayout =
        when (this) {
            SHORT -> ValueLayout.JAVA_SHORT
            INT -> ValueLayout.JAVA_INT
            LONG -> ValueLayout.JAVA_LONG
            ADDRESS -> ValueLayout.ADDRESS
        }
}

/**
 * Declarative specification for a single FFM downcall bound by `:platform`.
 */
@MazewallInternal
public data class PlatformDowncallSpec(
    public val symbolName: String,
    public val returnLayout: DowncallLayout,
    public val parameterLayouts: List<DowncallLayout>,
    public val capturesErrno: Boolean = true,
    public val firstVariadicArg: Int? = null,
    public val critical: Boolean = false,
    public val optionalOnHost: Boolean = false,
) {
    init {
        if (firstVariadicArg != null) {
            require(firstVariadicArg in 0..parameterLayouts.size) {
                "firstVariadicArg=$firstVariadicArg out of bounds for $symbolName with ${parameterLayouts.size} params"
            }
        }
    }

    public fun toFunctionDescriptor(): FunctionDescriptor =
        DowncallLinkerBridge.descriptor(
            returnLayout.toValueLayout(),
            parameterLayouts.map(DowncallLayout::toValueLayout).toTypedArray(),
        )

    public fun bind(
        linker: Linker,
        symbol: MemorySegment,
    ): MethodHandle = DowncallLinkerBridge.bind(linker, symbol, toFunctionDescriptor(), toLinkerOptions())

    public fun toLinkerOptions(): Array<Linker.Option> {
        val options = ArrayList<Linker.Option>(MAX_LINKER_OPTIONS)
        firstVariadicArg?.let { options.add(Linker.Option.firstVariadicArg(it)) }
        if (critical) {
            options.add(Linker.Option.critical(false))
        }
        if (capturesErrno) {
            options.add(Linker.Option.captureCallState("errno"))
        }
        return options.toTypedArray()
    }

    private companion object {
        private const val MAX_LINKER_OPTIONS = 3
    }
}

/**
 * Single source of truth for every FFM downcall descriptor bound in `:platform`.
 *
 * Runtime binding helpers (`RealNativeEngine`, `RealNativeNetworking`, `RealNativeFileSystem`,
 * `RealNativeMemory`, `RealNativeProcess`, `RealNativeSubprocess`, `RealNativeHelper`, and
 * `RealNativeStackContexts`) consume these specs directly, and parity tests verify exact
 * alignment with `:sbob:graalvm-feature`'s `MazewallDowncallCatalog` and `:portals:worker`'s
 * `reachability-metadata.json`.
 */
@MazewallInternal
public object PlatformDowncallCatalog {
    private val S = DowncallLayout.SHORT
    private val I = DowncallLayout.INT
    private val L = DowncallLayout.LONG
    private val A = DowncallLayout.ADDRESS

    // --- RealNativeEngine ---
    public val SYSCALL: PlatformDowncallSpec =
        PlatformDowncallSpec("syscall", L, listOf(L, L, L, L, L, L, L), firstVariadicArg = 1)
    public val IOCTL_ADDR: PlatformDowncallSpec =
        PlatformDowncallSpec("ioctl", I, listOf(I, L, A), firstVariadicArg = 2)
    public val IOCTL_LONG: PlatformDowncallSpec =
        PlatformDowncallSpec("ioctl", I, listOf(I, L, L), firstVariadicArg = 2)
    public val FCNTL: PlatformDowncallSpec =
        PlatformDowncallSpec("fcntl", I, listOf(I, I, L), firstVariadicArg = 2)
    public val POLL: PlatformDowncallSpec =
        PlatformDowncallSpec("poll", I, listOf(A, L, I))
    public val CRITICAL_SYSCALL3: PlatformDowncallSpec =
        PlatformDowncallSpec("syscall", L, listOf(L, L, L, L), firstVariadicArg = 1, critical = true)
    public val RAW_SYSCALL6: PlatformDowncallSpec =
        PlatformDowncallSpec("syscall", L, listOf(L, L, L, L, L, L, L), capturesErrno = false, firstVariadicArg = 1)

    // --- RealNativeNetworking ---
    public val SOCKETPAIR: PlatformDowncallSpec =
        PlatformDowncallSpec("socketpair", I, listOf(I, I, I, A))
    public val SOCKET: PlatformDowncallSpec =
        PlatformDowncallSpec("socket", I, listOf(I, I, I))
    public val BIND: PlatformDowncallSpec =
        PlatformDowncallSpec("bind", I, listOf(I, A, I))
    public val LISTEN: PlatformDowncallSpec =
        PlatformDowncallSpec("listen", I, listOf(I, I))
    public val ACCEPT: PlatformDowncallSpec =
        PlatformDowncallSpec("accept", I, listOf(I, A, A))
    public val ACCEPT4: PlatformDowncallSpec =
        PlatformDowncallSpec("accept4", I, listOf(I, A, A, I))
    public val CONNECT: PlatformDowncallSpec =
        PlatformDowncallSpec("connect", I, listOf(I, A, I))
    public val SENDMSG: PlatformDowncallSpec =
        PlatformDowncallSpec("sendmsg", L, listOf(I, A, I))
    public val RECVMSG: PlatformDowncallSpec =
        PlatformDowncallSpec("recvmsg", L, listOf(I, A, I))
    public val RECV: PlatformDowncallSpec =
        PlatformDowncallSpec("recv", L, listOf(I, A, L, I))
    public val GETSOCKOPT: PlatformDowncallSpec =
        PlatformDowncallSpec("getsockopt", I, listOf(I, I, I, A, A))
    public val GETPEERNAME: PlatformDowncallSpec =
        PlatformDowncallSpec("getpeername", I, listOf(I, A, A))
    public val GETSOCKNAME: PlatformDowncallSpec =
        PlatformDowncallSpec("getsockname", I, listOf(I, A, A))
    public val SHUTDOWN: PlatformDowncallSpec =
        PlatformDowncallSpec("shutdown", I, listOf(I, I))

    // --- RealNativeFileSystem ---
    public val LREMOVEXATTR: PlatformDowncallSpec =
        PlatformDowncallSpec("lremovexattr", I, listOf(A, A))
    public val LGETXATTR: PlatformDowncallSpec =
        PlatformDowncallSpec("lgetxattr", L, listOf(A, A, A, L))
    public val OPEN: PlatformDowncallSpec =
        PlatformDowncallSpec("open", I, listOf(A, I, I), firstVariadicArg = 2)
    public val CLOSE: PlatformDowncallSpec =
        PlatformDowncallSpec("close", I, listOf(I))
    public val READLINK: PlatformDowncallSpec =
        PlatformDowncallSpec("readlink", L, listOf(A, A, L))
    public val FSTATVFS: PlatformDowncallSpec =
        PlatformDowncallSpec("fstatvfs", I, listOf(I, A))
    public val MMAP: PlatformDowncallSpec =
        PlatformDowncallSpec("mmap", A, listOf(A, L, I, I, I, L))
    public val OPENAT: PlatformDowncallSpec =
        PlatformDowncallSpec("openat", I, listOf(I, A, I, I), firstVariadicArg = 3)

    // --- RealNativeMemory & RealNativeHelper ---
    public val PROCESS_VM_READV: PlatformDowncallSpec =
        PlatformDowncallSpec("process_vm_readv", L, listOf(I, A, L, A, L, L))
    public val PROCESS_VM_WRITEV: PlatformDowncallSpec =
        PlatformDowncallSpec("process_vm_writev", L, listOf(I, A, L, A, L, L))
    public val READ: PlatformDowncallSpec =
        PlatformDowncallSpec("read", L, listOf(I, A, L))
    public val WRITE: PlatformDowncallSpec =
        PlatformDowncallSpec("write", L, listOf(I, A, L))
    public val WRITEV: PlatformDowncallSpec =
        PlatformDowncallSpec("writev", L, listOf(I, A, I))
    public val STRERROR_R: PlatformDowncallSpec =
        PlatformDowncallSpec("strerror_r", I, listOf(I, A, L), capturesErrno = false)

    // --- RealNativeProcess ---
    public val SETRLIMIT: PlatformDowncallSpec =
        PlatformDowncallSpec("setrlimit", I, listOf(I, A))
    public val GETRLIMIT: PlatformDowncallSpec =
        PlatformDowncallSpec("getrlimit", I, listOf(I, A))
    public val PRCTL: PlatformDowncallSpec =
        PlatformDowncallSpec("prctl", I, listOf(I, L, L, L, L), firstVariadicArg = 1)
    public val GETTID: PlatformDowncallSpec =
        PlatformDowncallSpec("gettid", I, emptyList())
    public val PIDFD_OPEN: PlatformDowncallSpec =
        PlatformDowncallSpec("pidfd_open", I, listOf(I, I))
    public val PIDFD_GETFD: PlatformDowncallSpec =
        PlatformDowncallSpec("pidfd_getfd", I, listOf(I, I, I))
    public val ARCH_PRCTL_LONG: PlatformDowncallSpec =
        PlatformDowncallSpec("arch_prctl", I, listOf(I, L), optionalOnHost = true)
    public val ARCH_PRCTL_ADDR: PlatformDowncallSpec =
        PlatformDowncallSpec("arch_prctl", I, listOf(I, A), optionalOnHost = true)
    public val KILL: PlatformDowncallSpec =
        PlatformDowncallSpec("kill", I, listOf(I, I))
    public val GETPGID: PlatformDowncallSpec =
        PlatformDowncallSpec("getpgid", I, listOf(I))
    public val GETPGRP: PlatformDowncallSpec =
        PlatformDowncallSpec("getpgrp", I, emptyList())
    public val GETPPID: PlatformDowncallSpec =
        PlatformDowncallSpec("getppid", I, emptyList())

    // --- RealNativeSubprocess ---
    public val POSIX_SPAWNATTR_INIT: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_init", I, listOf(A), capturesErrno = false)
    public val POSIX_SPAWNATTR_DESTROY: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_destroy", I, listOf(A), capturesErrno = false)
    public val POSIX_SPAWNATTR_SETFLAGS: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_setflags", I, listOf(A, S), capturesErrno = false)
    public val POSIX_SPAWNATTR_SETPGROUP: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_setpgroup", I, listOf(A, I), capturesErrno = false)
    public val POSIX_SPAWNATTR_SETSIGMASK: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_setsigmask", I, listOf(A, A), capturesErrno = false)
    public val POSIX_SPAWNATTR_SETSIGDEFAULT: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawnattr_setsigdefault", I, listOf(A, A), capturesErrno = false)
    public val POSIX_SPAWN_FILE_ACTIONS_INIT: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_init", I, listOf(A), capturesErrno = false)
    public val POSIX_SPAWN_FILE_ACTIONS_DESTROY: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_destroy", I, listOf(A), capturesErrno = false)
    public val POSIX_SPAWN_FILE_ACTIONS_ADDDUP2: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_adddup2", I, listOf(A, I, I), capturesErrno = false)
    public val POSIX_SPAWN_FILE_ACTIONS_ADDCLOSE: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_addclose", I, listOf(A, I), capturesErrno = false)
    public val POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_addchdir_np", I, listOf(A, A), capturesErrno = false, optionalOnHost = true)
    public val POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn_file_actions_addclosefrom_np", I, listOf(A, I), capturesErrno = false, optionalOnHost = true)
    public val POSIX_SPAWN: PlatformDowncallSpec =
        PlatformDowncallSpec("posix_spawn", I, listOf(A, A, A, A, A, A), capturesErrno = false)
    public val SIGEMPTYSET: PlatformDowncallSpec =
        PlatformDowncallSpec("sigemptyset", I, listOf(A))
    public val SIGADDSET: PlatformDowncallSpec =
        PlatformDowncallSpec("sigaddset", I, listOf(A, I))
    public val PIPE2: PlatformDowncallSpec =
        PlatformDowncallSpec("pipe2", I, listOf(A, I))
    public val EPOLL_CREATE1: PlatformDowncallSpec =
        PlatformDowncallSpec("epoll_create1", I, listOf(I))
    public val EPOLL_CTL: PlatformDowncallSpec =
        PlatformDowncallSpec("epoll_ctl", I, listOf(I, I, I, A))
    public val EPOLL_WAIT: PlatformDowncallSpec =
        PlatformDowncallSpec("epoll_wait", I, listOf(I, A, I, I))
    public val WAITID: PlatformDowncallSpec =
        PlatformDowncallSpec("waitid", I, listOf(I, I, A, I))
    public val PIDFD_SEND_SIGNAL: PlatformDowncallSpec =
        PlatformDowncallSpec("pidfd_send_signal", I, listOf(I, I, A, I), optionalOnHost = true)
    public val CLOSE_RANGE: PlatformDowncallSpec =
        PlatformDowncallSpec("close_range", I, listOf(I, I, I), optionalOnHost = true)
    public val EVENTFD: PlatformDowncallSpec =
        PlatformDowncallSpec("eventfd", I, listOf(I, I))

    // --- RealNativeStackContexts ---
    public val MAZEWALL_LIVE_INFO_V1: PlatformDowncallSpec =
        PlatformDowncallSpec("mazewall_live_info_v1", I, listOf(A, I), capturesErrno = false, optionalOnHost = true)
    public val MAZEWALL_LIVE_LIFECYCLE_V1: PlatformDowncallSpec =
        PlatformDowncallSpec("mazewall_live_lifecycle_v1", I, listOf(A, I, A, I), capturesErrno = false, optionalOnHost = true)
    public val MAZEWALL_LIVE_COPY_V1: PlatformDowncallSpec =
        PlatformDowncallSpec("mazewall_live_copy_v1", I, listOf(A, I, A, I), capturesErrno = false, optionalOnHost = true)
    public val MAZEWALL_LIVE_MATCH_ARGUMENTS_V1: PlatformDowncallSpec =
        PlatformDowncallSpec("mazewall_live_match_arguments_v1", I, listOf(A, I, A, I), capturesErrno = false, optionalOnHost = true)

    /** Complete ordered list of every FFM downcall spec bound in `:platform`. */
    public val all: List<PlatformDowncallSpec> =
        listOf(
            SYSCALL,
            IOCTL_ADDR,
            IOCTL_LONG,
            FCNTL,
            POLL,
            CRITICAL_SYSCALL3,
            RAW_SYSCALL6,
            SOCKETPAIR,
            SOCKET,
            BIND,
            LISTEN,
            ACCEPT,
            ACCEPT4,
            CONNECT,
            SENDMSG,
            RECVMSG,
            RECV,
            GETSOCKOPT,
            GETPEERNAME,
            GETSOCKNAME,
            SHUTDOWN,
            LREMOVEXATTR,
            LGETXATTR,
            OPEN,
            CLOSE,
            READLINK,
            FSTATVFS,
            MMAP,
            OPENAT,
            PROCESS_VM_READV,
            PROCESS_VM_WRITEV,
            READ,
            WRITE,
            WRITEV,
            STRERROR_R,
            SETRLIMIT,
            GETRLIMIT,
            PRCTL,
            GETTID,
            PIDFD_OPEN,
            PIDFD_GETFD,
            ARCH_PRCTL_LONG,
            ARCH_PRCTL_ADDR,
            KILL,
            GETPGID,
            GETPGRP,
            GETPPID,
            POSIX_SPAWNATTR_INIT,
            POSIX_SPAWNATTR_DESTROY,
            POSIX_SPAWNATTR_SETFLAGS,
            POSIX_SPAWNATTR_SETPGROUP,
            POSIX_SPAWNATTR_SETSIGMASK,
            POSIX_SPAWNATTR_SETSIGDEFAULT,
            POSIX_SPAWN_FILE_ACTIONS_INIT,
            POSIX_SPAWN_FILE_ACTIONS_DESTROY,
            POSIX_SPAWN_FILE_ACTIONS_ADDDUP2,
            POSIX_SPAWN_FILE_ACTIONS_ADDCLOSE,
            POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP,
            POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP,
            POSIX_SPAWN,
            SIGEMPTYSET,
            SIGADDSET,
            PIPE2,
            EPOLL_CREATE1,
            EPOLL_CTL,
            EPOLL_WAIT,
            WAITID,
            PIDFD_SEND_SIGNAL,
            CLOSE_RANGE,
            EVENTFD,
            MAZEWALL_LIVE_INFO_V1,
            MAZEWALL_LIVE_LIFECYCLE_V1,
            MAZEWALL_LIVE_COPY_V1,
            MAZEWALL_LIVE_MATCH_ARGUMENTS_V1,
        )
}
