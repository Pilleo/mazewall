@file:Suppress(
    "ElseCaseInsteadOfExhaustiveWhen",
    "Nested syscall-domain routers deliberately return -1 for unsupported syscalls; that is the fail-closed kernel-number contract.",
)

package io.mazewall.platform.syscall

/** Immutable architecture-specific resolver for subprocess and IPC hardening syscalls. */
internal object SubprocessSyscallMapper {
    fun numberFor(
        syscall: Syscall,
        arch: Arch,
    ): Int =
        when (syscall) {
            Syscall.KILL,
            Syscall.TGKILL,
            Syscall.TKILL,
            Syscall.PIDFD_SEND_SIGNAL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.SETSID,
            Syscall.SETPGID,
            Syscall.SOCKETPAIR,
            -> numberForSignalsAndProcess(syscall, arch)

            Syscall.KCMP,
            Syscall.PROCESS_MADVISE,
            Syscall.PROCESS_MRELEASE,
            Syscall.MOVE_PAGES,
            Syscall.MIGRATE_PAGES,
            Syscall.GET_MEMPOLICY,
            Syscall.SHMGET,
            Syscall.SHMAT,
            Syscall.SHMCTL,
            Syscall.MEMFD_SECRET,
            -> numberForMemoryAndIpc(syscall, arch)

            Syscall.PRLIMIT64,
            Syscall.SETPRIORITY,
            Syscall.IOPRIO_SET,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
            Syscall.SCHED_SETAFFINITY,
            -> numberForSchedulingAndLimits(syscall, arch)

            else -> numberForKernelSurface(syscall, arch)
        }

    private fun numberForSignalsAndProcess(
        syscall: Syscall,
        arch: Arch,
    ): Int =
        when (syscall) {
            Syscall.KILL -> arch.kill
            Syscall.TGKILL -> arch.tgkill
            Syscall.TKILL -> arch.tkill
            Syscall.PIDFD_SEND_SIGNAL -> arch.pidfdSendSignal
            Syscall.RT_SIGQUEUEINFO -> arch.rtSigqueueinfo
            Syscall.RT_TGSIGQUEUEINFO -> arch.rtTgsigqueueinfo
            Syscall.SETSID -> arch.setsid
            Syscall.SETPGID -> arch.setpgid
            Syscall.SOCKETPAIR -> arch.socketpair
            else -> -1
        }

    private fun numberForMemoryAndIpc(
        syscall: Syscall,
        arch: Arch,
    ): Int =
        when (syscall) {
            Syscall.KCMP -> arch.kcmp
            Syscall.PROCESS_MADVISE -> arch.processMadvise
            Syscall.PROCESS_MRELEASE -> arch.processMrelease
            Syscall.MOVE_PAGES -> arch.movePages
            Syscall.MIGRATE_PAGES -> arch.migratePages
            Syscall.GET_MEMPOLICY -> arch.getMempolicy
            Syscall.SHMGET -> arch.shmget
            Syscall.SHMAT -> arch.shmat
            Syscall.SHMCTL -> arch.shmctl
            Syscall.MEMFD_SECRET -> arch.memfdSecret
            else -> -1
        }

    private fun numberForSchedulingAndLimits(
        syscall: Syscall,
        arch: Arch,
    ): Int =
        when (syscall) {
            Syscall.PRLIMIT64 -> arch.prlimit64
            Syscall.SETPRIORITY -> arch.setpriority
            Syscall.IOPRIO_SET -> arch.ioprioSet
            Syscall.SCHED_SETSCHEDULER -> arch.schedSetscheduler
            Syscall.SCHED_SETPARAM -> arch.schedSetparam
            Syscall.SCHED_SETATTR -> arch.schedSetattr
            Syscall.SCHED_SETAFFINITY -> arch.schedSetaffinity
            else -> -1
        }

    private fun numberForKernelSurface(
        syscall: Syscall,
        arch: Arch,
    ): Int =
        when (syscall) {
            Syscall.IO_URING_REGISTER -> arch.ioUringRegister
            Syscall.PERF_EVENT_OPEN -> arch.perfEventOpen
            Syscall.KEYCTL -> arch.keyctl
            Syscall.ADD_KEY -> arch.addKey
            Syscall.REQUEST_KEY -> arch.requestKey
            Syscall.MOVE_MOUNT -> arch.moveMount
            Syscall.FSOPEN -> arch.fsopen
            Syscall.OPEN_TREE -> arch.openTree
            else -> -1
        }
}
