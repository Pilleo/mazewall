package io.mazewall.platform.syscall

import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Additional Linux UAPI syscalls hardened in worker/helper/subprocess Seccomp filters.
 *
 * Kept separate from [Syscall] to preserve frozen `platform/api/platform.api` snapshots while
 * remaining single-sourced and cross-checked by `CAbiLayoutOracleTest`.
 */
@MazewallInternal
public enum class ExtraHardeningSyscall(
    public val kernelName: String,
    public val amd64: Int,
    public val aarch64: Int,
) {
    // Metadata mutation (ABI v1–v5 gaps & legacy node creation)
    FCHMODAT2("fchmodat2", 452, 452),
    MKNOD("mknod", 133, -1),
    MKNODAT("mknodat", 259, 33),
    SETXATTR("setxattr", 188, 5),
    LSETXATTR("lsetxattr", 189, 6),
    FSETXATTR("fsetxattr", 190, 7),
    REMOVEXATTR("removexattr", 197, 14),
    LREMOVEXATTR("lremovexattr", 198, 15),
    FREMOVEXATTR("fremovexattr", 199, 16),

    // SysV IPC (semaphores & message queues)
    SEMGET("semget", 64, 190),
    SEMOP("semop", 65, 193),
    SEMCTL("semctl", 66, 191),
    SEMTIMEDOP("semtimedop", 220, 192),
    MSGGET("msgget", 68, 186),
    MSGSND("msgsnd", 69, 189),
    MSGRCV("msgrcv", 70, 188),
    MSGCTL("msgctl", 71, 187),

    // POSIX message queues
    MQ_OPEN("mq_open", 240, 180),
    MQ_UNLINK("mq_unlink", 241, 181),
    ;

    public fun numberFor(arch: Arch): Int =
        when (arch) {
            Arch.AMD64 -> amd64
            Arch.AARCH64 -> aarch64
            else -> error("Unsupported architecture for ExtraHardeningSyscall.$name: $arch")
        }
}

/** Grouped views over [ExtraHardeningSyscall] shared by Seccomp composers. */
@MazewallInternal
public object ExtraHardeningSyscallGroups {
    public val METADATA_MUTATION: List<ExtraHardeningSyscall> =
        listOf(
            ExtraHardeningSyscall.FCHMODAT2,
            ExtraHardeningSyscall.MKNOD,
            ExtraHardeningSyscall.MKNODAT,
            ExtraHardeningSyscall.SETXATTR,
            ExtraHardeningSyscall.LSETXATTR,
            ExtraHardeningSyscall.FSETXATTR,
            ExtraHardeningSyscall.REMOVEXATTR,
            ExtraHardeningSyscall.LREMOVEXATTR,
            ExtraHardeningSyscall.FREMOVEXATTR,
        )

    public val SYSV_IPC: List<ExtraHardeningSyscall> =
        listOf(
            ExtraHardeningSyscall.SEMGET,
            ExtraHardeningSyscall.SEMOP,
            ExtraHardeningSyscall.SEMCTL,
            ExtraHardeningSyscall.SEMTIMEDOP,
            ExtraHardeningSyscall.MSGGET,
            ExtraHardeningSyscall.MSGSND,
            ExtraHardeningSyscall.MSGRCV,
            ExtraHardeningSyscall.MSGCTL,
        )

    public val POSIX_MQ: List<ExtraHardeningSyscall> =
        listOf(
            ExtraHardeningSyscall.MQ_OPEN,
            ExtraHardeningSyscall.MQ_UNLINK,
        )

    public val IPC_ALL: List<ExtraHardeningSyscall> = SYSV_IPC + POSIX_MQ

    public val ALL: List<ExtraHardeningSyscall> = METADATA_MUTATION + IPC_ALL

    public fun numbersFor(
        arch: Arch,
        syscalls: List<ExtraHardeningSyscall>,
    ): List<Int> = syscalls.map { it.numberFor(arch) }.filter { it >= 0 }
}
