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
    SETXATTRAT("setxattrat", 463, 463),
    REMOVEXATTR("removexattr", 197, 14),
    LREMOVEXATTR("lremovexattr", 198, 15),
    FREMOVEXATTR("fremovexattr", 199, 16),
    REMOVEXATTRAT("removexattrat", 466, 466),
    FILE_SETATTR("file_setattr", 469, 469),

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
    MQ_TIMEDSEND("mq_timedsend", 242, 182),
    MQ_TIMEDRECEIVE("mq_timedreceive", 243, 183),
    MQ_NOTIFY("mq_notify", 244, 184),
    MQ_GETSETATTR("mq_getsetattr", 245, 185),

    // Kernel surface, mount API, handles, LSM & root-escape syscalls (Linux 5.x–7.x)
    FSCONFIG("fsconfig", 431, 431),
    FSMOUNT("fsmount", 432, 432),
    FSPICK("fspick", 433, 433),
    MOUNT_SETATTR("mount_setattr", 442, 442),
    OPEN_TREE_ATTR("open_tree_attr", 467, 467),
    OPEN_BY_HANDLE_AT("open_by_handle_at", 304, 265),
    LSM_SET_SELF_ATTR("lsm_set_self_attr", 460, 460),
    DELETE_MODULE("delete_module", 176, 106),
    KEXEC_LOAD("kexec_load", 246, 104),
    KEXEC_FILE_LOAD("kexec_file_load", 320, 294),
    QUOTACTL_FD("quotactl_fd", 443, 443),
    FCHROOT("fchroot", 472, 472),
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
            ExtraHardeningSyscall.SETXATTRAT,
            ExtraHardeningSyscall.REMOVEXATTR,
            ExtraHardeningSyscall.LREMOVEXATTR,
            ExtraHardeningSyscall.FREMOVEXATTR,
            ExtraHardeningSyscall.REMOVEXATTRAT,
            ExtraHardeningSyscall.FILE_SETATTR,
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
            ExtraHardeningSyscall.MQ_TIMEDSEND,
            ExtraHardeningSyscall.MQ_TIMEDRECEIVE,
            ExtraHardeningSyscall.MQ_NOTIFY,
            ExtraHardeningSyscall.MQ_GETSETATTR,
        )

    public val KERNEL_SURFACE_AND_MOUNT: List<ExtraHardeningSyscall> =
        listOf(
            ExtraHardeningSyscall.FSCONFIG,
            ExtraHardeningSyscall.FSMOUNT,
            ExtraHardeningSyscall.FSPICK,
            ExtraHardeningSyscall.MOUNT_SETATTR,
            ExtraHardeningSyscall.OPEN_TREE_ATTR,
            ExtraHardeningSyscall.OPEN_BY_HANDLE_AT,
            ExtraHardeningSyscall.LSM_SET_SELF_ATTR,
            ExtraHardeningSyscall.DELETE_MODULE,
            ExtraHardeningSyscall.KEXEC_LOAD,
            ExtraHardeningSyscall.KEXEC_FILE_LOAD,
            ExtraHardeningSyscall.QUOTACTL_FD,
            ExtraHardeningSyscall.FCHROOT,
        )

    public val IPC_ALL: List<ExtraHardeningSyscall> = SYSV_IPC + POSIX_MQ

    public val ALL: List<ExtraHardeningSyscall> = METADATA_MUTATION + IPC_ALL + KERNEL_SURFACE_AND_MOUNT

    public fun numbersFor(
        arch: Arch,
        syscalls: List<ExtraHardeningSyscall>,
    ): List<Int> = syscalls.map { it.numberFor(arch) }.filter { it >= 0 }
}
