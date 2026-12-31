package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.syscall.Syscall

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Classifies Java thread states and JDK 25 Linux native stack frames into disjoint syscall
 * families so [LiveStackCorrelator] can disambiguate 15-char Linux `comm` pool collisions
 * (such as `mcp-stdio-client-{reader,stderr,writer}` -> `mcp-stdio-clien`).
 */
internal object LiveStackFrameClassifier {
    /** Disjoint native syscall families verified against OpenJDK 25 Linux native frames. */
    internal enum class NativeSyscallFamily {
        SLEEP,
        POLL,
        FUTEX,
        WRITE,
        READ,
        CONNECT,
        ACCEPT,
        OPEN,
        FSYNC,
        STAT,
        BIND,
        LISTEN,
        SOCKET,
        MMAP,
        TRUNCATE,
    }

    internal val SLEEP_SYSCALLS: Set<Syscall> = setOf(Syscall.NANOSLEEP, Syscall.CLOCK_NANOSLEEP)
    internal val POLL_SYSCALLS: Set<Syscall> = setOf(Syscall.POLL, Syscall.PPOLL, Syscall.SELECT, Syscall.PSELECT6)
    internal val FUTEX_SYSCALLS: Set<Syscall> = setOf(Syscall.FUTEX, Syscall.FUTEX_WAITV)
    internal val EPOLL_SYSCALLS: Set<Syscall> = setOf(Syscall.EPOLL_WAIT, Syscall.EPOLL_PWAIT, Syscall.EPOLL_PWAIT2)

    private const val MAX_FFM_TRAMPOLINE_DEPTH = 16
    private const val LAMBDA_FORM_PREFIX = "java.lang.invoke.LambdaForm$"
    private const val METHOD_HANDLE_PREFIX = "java.lang.invoke.MethodHandle"
    private const val FFM_DOWNCALL_STUB_PREFIX = "jdk.internal.foreign.abi.DowncallStub"
    private const val FFM_ABI_PREFIX = "jdk.internal.foreign.abi."

    internal val IDLE_EPOLL_METHOD_NAMES: Set<String> =
        setOf(
            "epoll_wait",
            "epoll_pwait",
            "epollWait",
            "epollWait0",
            "epollWaitNow",
            "epollBusyWait0",
            "kevent",
            "kevent64",
            "keventWait",
        )

    internal val ALWAYS_IDLE_SELECTOR_FRAMES: Set<Pair<String, String>> =
        setOf(
            "sun.nio.ch.EPoll" to "wait",
            "io.netty.channel.epoll.Native" to "epollWait",
            "io.netty.channel.epoll.Native" to "epollWait0",
            "io.netty.channel.epoll.Native" to "epollWaitNow",
            "io.netty.channel.epoll.Native" to "epollBusyWait0",
            "io.netty.channel.kqueue.Native" to "keventWait",
            "io.netty.channel.kqueue.Native" to "kevent",
            "sun.nio.ch.KQueue" to "poll",
        )

    private val IDLE_FUTEX_WAIT_FRAMES: Set<Pair<String, String>> =
        setOf(
            "jdk.internal.misc.Unsafe" to "park",
            "java.lang.Object" to "wait0",
            "java.lang.Object" to "wait",
        )

    private val IDLE_THREAD_SLEEP_FRAMES: Set<Pair<String, String>> =
        setOf(
            "java.lang.Thread" to "sleep0",
            "java.lang.Thread" to "sleepNanos0",
        )

    private val IDLE_NET_POLL_FRAMES: Set<Pair<String, String>> =
        setOf(
            "sun.nio.ch.Net" to "poll",
            "sun.nio.ch.Net" to "poll0",
            "sun.nio.ch.Net" to "pollConnect",
            "sun.nio.ch.PollSelectorImpl" to "poll",
        )

    internal val FRAMES_BY_FAMILY: Map<NativeSyscallFamily, Set<Pair<String, String>>> =
        mapOf(
            NativeSyscallFamily.SLEEP to IDLE_THREAD_SLEEP_FRAMES,
            NativeSyscallFamily.POLL to (IDLE_NET_POLL_FRAMES + ("sun.nio.fs.LinuxWatchService" to "poll")),
            NativeSyscallFamily.FUTEX to IDLE_FUTEX_WAIT_FRAMES,
            NativeSyscallFamily.WRITE to
                setOf(
                    "java.io.FileOutputStream" to "writeBytes",
                    "java.io.FileOutputStream" to "write",
                    "java.io.RandomAccessFile" to "write0",
                    "java.io.RandomAccessFile" to "writeBytes0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "write0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "pwrite0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "writev0",
                    "sun.nio.ch.FileDispatcherImpl" to "write0",
                    "sun.nio.ch.FileDispatcherImpl" to "pwrite0",
                    "sun.nio.ch.FileDispatcherImpl" to "writev0",
                    "sun.nio.ch.FileDispatcherImpl" to "transferTo0",
                    "sun.nio.ch.FileDispatcherImpl" to "transferFrom0",
                    "sun.nio.ch.SocketDispatcher" to "write0",
                    "sun.nio.ch.SocketDispatcher" to "writev0",
                    "sun.nio.ch.DatagramDispatcher" to "write0",
                    "sun.nio.ch.DatagramDispatcher" to "writev0",
                    "sun.nio.ch.DatagramChannelImpl" to "send0",
                    "sun.nio.ch.Net" to "sendOOB",
                    "sun.nio.ch.IOUtil" to "write1",
                    "sun.nio.ch.EventFD" to "set0",
                    "sun.nio.fs.UnixNativeDispatcher" to "write0",
                    "sun.nio.fs.LinuxNativeDispatcher" to "directCopy0",
                    "sun.nio.ch.sctp.SctpChannelImpl" to "send0",
                ),
            NativeSyscallFamily.READ to
                setOf(
                    "java.io.FileInputStream" to "readBytes",
                    "java.io.FileInputStream" to "read0",
                    "java.io.RandomAccessFile" to "read0",
                    "java.io.RandomAccessFile" to "readBytes0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "read0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "pread0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "readv0",
                    "sun.nio.ch.FileDispatcherImpl" to "read0",
                    "sun.nio.ch.FileDispatcherImpl" to "pread0",
                    "sun.nio.ch.FileDispatcherImpl" to "readv0",
                    "sun.nio.ch.SocketDispatcher" to "read0",
                    "sun.nio.ch.SocketDispatcher" to "readv0",
                    "sun.nio.ch.DatagramDispatcher" to "read0",
                    "sun.nio.ch.DatagramDispatcher" to "readv0",
                    "sun.nio.ch.DatagramChannelImpl" to "receive0",
                    "sun.nio.ch.IOUtil" to "drain",
                    "sun.nio.ch.IOUtil" to "drain1",
                    "sun.nio.fs.UnixNativeDispatcher" to "read0",
                    "sun.nio.ch.sctp.SctpChannelImpl" to "receive0",
                ),
            NativeSyscallFamily.CONNECT to
                setOf(
                    "sun.nio.ch.Net" to "connect0",
                    "sun.nio.ch.UnixDomainSockets" to "connect0",
                    "sun.nio.ch.sctp.SctpNet" to "connect0",
                ),
            NativeSyscallFamily.ACCEPT to
                setOf(
                    "sun.nio.ch.Net" to "accept",
                    "sun.nio.ch.UnixDomainSockets" to "accept0",
                ),
            NativeSyscallFamily.OPEN to
                setOf(
                    "java.io.FileInputStream" to "open0",
                    "java.io.FileOutputStream" to "open0",
                    "java.io.RandomAccessFile" to "open0",
                    "java.io.UnixFileSystem" to "createFileExclusively0",
                    "sun.nio.fs.UnixNativeDispatcher" to "open0",
                    "sun.nio.fs.UnixNativeDispatcher" to "openat0",
                    "sun.nio.fs.UnixNativeDispatcher" to "opendir0",
                    "sun.nio.ch.InheritedChannel" to "open0",
                ),
            NativeSyscallFamily.FSYNC to
                setOf(
                    "java.io.FileDescriptor" to "sync0",
                    "sun.nio.ch.UnixFileDispatcherImpl" to "force0",
                    "sun.nio.ch.FileDispatcherImpl" to "force0",
                ),
            NativeSyscallFamily.STAT to
                setOf(
                    "sun.nio.fs.UnixNativeDispatcher" to "stat0",
                    "sun.nio.fs.UnixNativeDispatcher" to "lstat0",
                    "sun.nio.fs.UnixNativeDispatcher" to "fstatat0",
                    "java.io.UnixFileSystem" to "getBooleanAttributes0",
                    "java.io.UnixFileSystem" to "getLastModifiedTime0",
                    "java.io.UnixFileSystem" to "getLength0",
                ),
            NativeSyscallFamily.BIND to
                setOf(
                    "sun.nio.ch.Net" to "bind0",
                    "sun.nio.ch.UnixDomainSockets" to "bind0",
                ),
            NativeSyscallFamily.LISTEN to
                setOf(
                    "sun.nio.ch.Net" to "listen",
                    "sun.nio.ch.sctp.SctpNet" to "listen0",
                ),
            NativeSyscallFamily.SOCKET to
                setOf(
                    "sun.nio.ch.Net" to "socket0",
                    "sun.nio.ch.UnixDomainSockets" to "socket0",
                    "sun.nio.ch.sctp.SctpNet" to "socket0",
                ),
            NativeSyscallFamily.MMAP to
                setOf(
                    "sun.nio.ch.UnixFileDispatcherImpl" to "map0",
                    "sun.nio.ch.FileDispatcherImpl" to "map0",
                ),
            NativeSyscallFamily.TRUNCATE to
                setOf(
                    "sun.nio.ch.UnixFileDispatcherImpl" to "truncate0",
                    "sun.nio.ch.FileDispatcherImpl" to "truncate0",
                    "java.io.RandomAccessFile" to "setLength0",
                ),
        )

    private val SYSCALLS_BY_FAMILY: Map<NativeSyscallFamily, Set<Syscall>> =
        mapOf(
            NativeSyscallFamily.SLEEP to SLEEP_SYSCALLS,
            NativeSyscallFamily.POLL to POLL_SYSCALLS,
            NativeSyscallFamily.FUTEX to FUTEX_SYSCALLS,
            NativeSyscallFamily.WRITE to
                setOf(
                    Syscall.WRITE,
                    Syscall.WRITEV,
                    Syscall.PWRITE64,
                    Syscall.PWRITEV,
                    Syscall.PWRITEV2,
                    Syscall.SENDTO,
                    Syscall.SENDMSG,
                    Syscall.SENDMMSG,
                    Syscall.SENDFILE,
                    Syscall.COPY_FILE_RANGE,
                    Syscall.SPLICE,
                    Syscall.VMSPLICE,
                ),
            NativeSyscallFamily.READ to
                setOf(
                    Syscall.READ,
                    Syscall.READV,
                    Syscall.PREAD64,
                    Syscall.PREADV,
                    Syscall.PREADV2,
                    Syscall.RECVFROM,
                    Syscall.RECVMSG,
                    Syscall.RECVMMSG,
                ),
            NativeSyscallFamily.CONNECT to setOf(Syscall.CONNECT),
            NativeSyscallFamily.ACCEPT to setOf(Syscall.ACCEPT, Syscall.ACCEPT4),
            NativeSyscallFamily.OPEN to setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2, Syscall.CREAT),
            NativeSyscallFamily.FSYNC to setOf(Syscall.FSYNC, Syscall.FDATASYNC),
            NativeSyscallFamily.STAT to setOf(Syscall.STATX, Syscall.FSTATAT),
            NativeSyscallFamily.BIND to setOf(Syscall.BIND),
            NativeSyscallFamily.LISTEN to setOf(Syscall.LISTEN),
            NativeSyscallFamily.SOCKET to setOf(Syscall.SOCKET),
            NativeSyscallFamily.MMAP to setOf(Syscall.MMAP),
            NativeSyscallFamily.TRUNCATE to setOf(Syscall.TRUNCATE, Syscall.FTRUNCATE),
        )

    internal val FAMILY_BY_FRAME: Map<Pair<String, String>, NativeSyscallFamily> = buildFamilyByFrame(FRAMES_BY_FAMILY)
    private val SYSCALL_FAMILY_BY_SYSCALL: Map<Syscall, NativeSyscallFamily> = buildSyscallFamilyIndex(SYSCALLS_BY_FAMILY)

    internal fun isInFfmDowncall(stack: List<StackTraceElement>): Boolean = scanFfmTrampolinePrefix(stack).first

    internal fun effectiveSyscallEntryFrame(stack: List<StackTraceElement>): StackTraceElement? {
        if (stack.isEmpty()) return null
        val (sawDowncallStub, idx) = scanFfmTrampolinePrefix(stack)
        return if (sawDowncallStub && idx < stack.size) stack[idx] else stack[0]
    }

    private fun scanFfmTrampolinePrefix(stack: List<StackTraceElement>): Pair<Boolean, Int> {
        val limit = stack.size.coerceAtMost(MAX_FFM_TRAMPOLINE_DEPTH)
        var sawDowncallStub = false
        var idx = 0
        while (idx < limit) {
            val cls = stack[idx].className
            if (!cls.startsWith(LAMBDA_FORM_PREFIX) && !cls.startsWith(FFM_ABI_PREFIX) && !cls.startsWith(METHOD_HANDLE_PREFIX)) {
                break
            }
            if (cls.startsWith(FFM_DOWNCALL_STUB_PREFIX)) {
                sawDowncallStub = true
            }
            idx++
        }
        return sawDowncallStub to idx
    }

    internal fun checkThreadStateEligible(
        state: Thread.State,
        trappedSyscall: Syscall?,
    ): Boolean =
        when (state) {
            Thread.State.RUNNABLE -> true
            Thread.State.TIMED_WAITING -> trappedSyscall in SLEEP_SYSCALLS || trappedSyscall in FUTEX_SYSCALLS
            Thread.State.WAITING, Thread.State.BLOCKED -> trappedSyscall in FUTEX_SYSCALLS
            Thread.State.NEW, Thread.State.TERMINATED -> false
        }

    internal fun checkIdlePlatformWaitFrame(
        top: StackTraceElement,
        trappedSyscall: Syscall?,
    ): Boolean {
        val frameKey = top.className to top.methodName
        return when {
            frameKey in ALWAYS_IDLE_SELECTOR_FRAMES -> true
            trappedSyscall != null && trappedSyscall !in EPOLL_SYSCALLS && top.methodName in IDLE_EPOLL_METHOD_NAMES -> true
            frameKey in IDLE_FUTEX_WAIT_FRAMES -> trappedSyscall !in FUTEX_SYSCALLS
            frameKey in IDLE_THREAD_SLEEP_FRAMES -> trappedSyscall !in SLEEP_SYSCALLS
            frameKey in IDLE_NET_POLL_FRAMES -> trappedSyscall !in POLL_SYSCALLS
            else -> false
        }
    }

    internal fun matchesSyscallNativeFamily(
        top: StackTraceElement,
        trappedSyscall: Syscall?,
    ): Boolean {
        if (!top.isNativeMethod || trappedSyscall == null) return false
        val expectedFamily = SYSCALL_FAMILY_BY_SYSCALL[trappedSyscall] ?: return false
        return FAMILY_BY_FRAME[top.className to top.methodName] == expectedFamily
    }

    /**
     * Returns `true` iff [top] is a known JDK native frame belonging to a different syscall family
     * than [trappedSyscall]. Never excludes on [FUTEX_SYSCALLS] because arbitrary JNI/glibc calls
     * can contend on internal arena mutex futexes.
     */
    internal fun isIncompatibleSyscallNativeFrame(
        top: StackTraceElement,
        trappedSyscall: Syscall?,
    ): Boolean {
        val expectedFamily =
            if (top.isNativeMethod && trappedSyscall != null && trappedSyscall !in FUTEX_SYSCALLS) {
                SYSCALL_FAMILY_BY_SYSCALL[trappedSyscall]
            } else {
                null
            }
        val frameFamily = if (expectedFamily != null) FAMILY_BY_FRAME[top.className to top.methodName] else null
        return frameFamily != null && frameFamily != expectedFamily
    }

    private fun buildFamilyByFrame(framesByFamily: Map<NativeSyscallFamily, Set<Pair<String, String>>>): Map<Pair<String, String>, NativeSyscallFamily> {
        val index = LinkedHashMap<Pair<String, String>, NativeSyscallFamily>()
        for ((family, frames) in framesByFamily) {
            for (frame in frames) {
                val previous = index.put(frame, family)
                if (previous != null) error("Frame $frame mapped to both $previous and $family")
                check(frame !in ALWAYS_IDLE_SELECTOR_FRAMES) { "Frame $frame overlaps ALWAYS_IDLE_SELECTOR_FRAMES" }
            }
        }
        return index.toMap()
    }

    private fun buildSyscallFamilyIndex(syscallsByFamily: Map<NativeSyscallFamily, Set<Syscall>>): Map<Syscall, NativeSyscallFamily> {
        val index = LinkedHashMap<Syscall, NativeSyscallFamily>()
        for ((family, syscalls) in syscallsByFamily) {
            for (syscall in syscalls) {
                val previous = index.put(syscall, family)
                if (previous != null) error("Syscall $syscall mapped to both $previous and $family")
            }
        }
        return index.toMap()
    }
}
