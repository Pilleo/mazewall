package io.mazewall.platform.syscall

import java.util.Locale

/**
 * High-level syscall identifiers. Each variant resolves to an architecture-specific
 * syscall number via [Arch]. Syscalls unavailable on a given architecture (e.g. [OPEN]
 * on aarch64) are represented as -1 and silently skipped during filter construction.
 */
public enum class Syscall private constructor(
    private val numberSelector: (Arch) -> Int,
) {
    FORK({ it.fork }),
    VFORK({ it.vfork }),
    CLONE({ it.clone }),
    CLONE3({ it.clone3 }),
    EXECVE({ it.execve }),
    EXECVEAT({ it.execveat }),
    CONNECT({ it.connect }),
    BIND({ it.bind }),
    LISTEN({ it.listen }),
    ACCEPT({ it.accept }),
    ACCEPT4({ it.accept4 }),
    SENDTO({ it.sendto }),
    SENDMSG({ it.sendmsg }),
    RECVFROM({ it.recvfrom }),
    GETSOCKOPT({ it.getsockopt }),
    SETSOCKOPT({ it.setsockopt }),
    GETSOCKNAME({ it.getsockname }),
    GETPEERNAME({ it.getpeername }),
    SENDMMSG({ it.sendmmsg }),
    RECVMMSG({ it.recvmmsg }),
    OPEN({ it.open }),
    OPENAT({ it.openat }),
    OPENAT2({ it.openat2 }),
    MMAP({ it.mmap }),
    MPROTECT({ it.mprotect }),
    PKEY_MPROTECT({ it.pkeyMprotect }),
    MADVISE({ it.madvise }),
    PTRACE({ it.ptrace }),
    SOCKET({ it.socket }),
    INIT_MODULE({ it.initModule }),
    FINIT_MODULE({ it.finitModule }),
    MEMFD_CREATE({ it.memfdCreate }),
    IO_URING_SETUP({ it.ioUringSetup }),
    IO_URING_ENTER({ it.ioUringEnter }),
    BPF({ it.bpf }),
    PROCESS_VM_WRITEV({ it.processVmWritev }),
    PROCESS_VM_READV({ it.processVmReadv }),
    PIDFD_OPEN({ it.pidfdOpen }),
    PIDFD_GETFD({ it.pidfdGetFd }),
    USERFAULTFD({ it.userfaultfd }),
    UNSHARE({ it.unshare }),
    SETNS({ it.setns }),
    MOUNT({ it.mount }),
    UMOUNT2({ it.umount2 }),
    PIVOT_ROOT({ it.pivotRoot }),
    CHROOT({ it.chroot }),
    IOCTL({ it.ioctl }),
    PRCTL({ it.prctl }),
    ARCH_PRCTL({ it.archPrctl }),
    READ({ it.read }),
    WRITE({ it.write }),
    CLOSE({ it.close }),
    FSTAT({ it.fstat }),
    LSEEK({ it.lseek }),
    MUNMAP({ it.munmap }),
    BRK({ it.brk }),
    RT_SIGACTION({ it.rtSigaction }),
    RT_SIGPROCMASK({ it.rtSigprocmask }),
    RT_SIGRETURN({ it.rtSigreturn }),
    PREAD64({ it.pread64 }),
    PWRITE64({ it.pwrite64 }),
    FCNTL({ it.fcntl }),
    FUTEX({ it.futex }),
    SCHED_YIELD({ it.schedYield }),
    GETRANDOM({ it.getrandom }),
    CLOCK_GETTIME({ it.clockGettime }),
    EXIT({ it.exit }),
    EXIT_GROUP({ it.exitGroup }),
    GETPID({ it.getpid }),
    GETPPID({ it.getppid }),
    GETUID({ it.getuid }),
    GETEUID({ it.geteuid }),
    GETGID({ it.getgid }),
    GETEGID({ it.getegid }),
    GETTID({ it.gettid }),
    GETCWD({ it.getcwd }),
    UMASK({ it.umask }),
    CHOWN({ it.chown }),
    LCHOWN({ it.lchown }),
    FCHOWN({ it.fchown }),
    FCHOWNAT({ it.fchownat }),
    UTIME({ it.utime }),
    UTIMES({ it.utimes }),
    UTIMENSAT({ it.utimensat }),
    MKDIR({ it.mkdir }),
    MKDIRAT({ it.mkdirat }),
    RMDIR({ it.rmdir }),
    RENAME({ it.rename }),
    RENAMEAT({ it.renameat }),
    RENAMEAT2({ it.renameat2 }),
    LINK({ it.link }),
    LINKAT({ it.linkat }),
    UNLINK({ it.unlink }),
    UNLINKAT({ it.unlinkat }),
    SYMLINK({ it.symlink }),
    SYMLINKAT({ it.symlinkat }),
    READLINK({ it.readlink }),
    READLINKAT({ it.readlinkat }),
    CHMOD({ it.chmod }),
    FCHMOD({ it.fchmod }),
    FCHMODAT({ it.fchmodat }),
    FSTATAT({ it.fstatat }),
    STATX({ it.statx }),
    FSYNC({ it.fsync }),
    FDATASYNC({ it.fdatasync }),
    CREAT({ it.creat }),
    TRUNCATE({ it.truncate }),
    FTRUNCATE({ it.ftruncate }),
    PAUSE({ it.pause }),
    NANOSLEEP({ it.nanosleep }),
    KILL({ it.kill }),
    TGKILL({ it.tgkill }),
    TKILL({ it.tkill }),
    PIDFD_SEND_SIGNAL({ it.pidfdSendSignal }),
    RT_SIGQUEUEINFO({ it.rtSigqueueinfo }),
    RT_TGSIGQUEUEINFO({ it.rtTgsigqueueinfo }),
    KCMP({ it.kcmp }),
    PROCESS_MADVISE({ it.processMadvise }),
    PROCESS_MRELEASE({ it.processMrelease }),
    MOVE_PAGES({ it.movePages }),
    MIGRATE_PAGES({ it.migratePages }),
    GET_MEMPOLICY({ it.getMempolicy }),
    SHMGET({ it.shmget }),
    SHMAT({ it.shmat }),
    SHMCTL({ it.shmctl }),
    PRLIMIT64({ it.prlimit64 }),
    SETPRIORITY({ it.setpriority }),
    IOPRIO_SET({ it.ioprioSet }),
    SCHED_SETSCHEDULER({ it.schedSetscheduler }),
    SCHED_SETPARAM({ it.schedSetparam }),
    SCHED_SETATTR({ it.schedSetattr }),
    SCHED_SETAFFINITY({ it.schedSetaffinity }),
    MEMFD_SECRET({ it.memfdSecret }),
    IO_URING_REGISTER({ it.ioUringRegister }),
    PERF_EVENT_OPEN({ it.perfEventOpen }),
    KEYCTL({ it.keyctl }),
    ADD_KEY({ it.addKey }),
    REQUEST_KEY({ it.requestKey }),
    MOVE_MOUNT({ it.moveMount }),
    FSOPEN({ it.fsopen }),
    OPEN_TREE({ it.openTree }),
    SOCKETPAIR({ it.socketpair }),
    SETSID({ it.setsid }),
    SETPGID({ it.setpgid }),
    ;

    /** Canonical Linux UAPI syscall name (lower-case, byte-for-byte). */
    public val linuxName: String
        get() = if (this == FSTATAT) "newfstatat" else name.lowercase(Locale.ROOT)

    /** Returns the syscall number for the given [arch], or -1 if not available. */
    public fun numberFor(arch: Arch): Int = numberSelector(arch)

    public companion object {
        private val byLinuxName: Map<String, Syscall> = entries.associateBy(Syscall::linuxName)
        private val byArchAndNumber: Map<Arch, Map<Int, Syscall>> =
            mapOf(
                Arch.AMD64 to buildMap {
                    for (syscall in Syscall.entries) {
                        val nr = syscall.numberFor(Arch.AMD64)
                        if (nr >= 0) putIfAbsent(nr, syscall)
                    }
                },
                Arch.AARCH64 to buildMap {
                    for (syscall in Syscall.entries) {
                        val nr = syscall.numberFor(Arch.AARCH64)
                        if (nr >= 0) putIfAbsent(nr, syscall)
                    }
                },
            )

        /** Reverse lookup from an architecture-specific syscall number, or null if unknown. */
        @io.mazewall.platform.lifecycle.MazewallInternal
        public fun fromNumber(
            arch: Arch,
            nr: Int,
        ): Syscall? {
            val table = byArchAndNumber[arch]
            return when {
                nr < 0 -> null
                table != null -> table[nr]
                else -> entries.firstOrNull { it.numberFor(arch) == nr }
            }
        }

        /** Null if [name] is not a [Syscall] enum constant (e.g. recvmsg). */
        @JvmStatic
        public fun tryParse(name: String): Syscall? = entries.find { it.name == name.uppercase(Locale.US) }

        /** Exact byte-for-byte lowercase Linux syscall lookup (SBOB 2.8.1). */
        @JvmStatic
        public fun fromLinuxName(name: String): Syscall? = byLinuxName[name]
    }
}
