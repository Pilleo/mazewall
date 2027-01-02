package dev.mazewall.platform.seccomp

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

/** USER_NOTIF kinds shared by supervisor policy and profiler noise filtering. */
@MazewallInternal
public sealed interface SupervisedKind {
    public data object Open : SupervisedKind

    public data object Connect : SupervisedKind

    public data object Accept : SupervisedKind

    public data object Exec : SupervisedKind

    public data object Spawn : SupervisedKind

    public data object Unknown : SupervisedKind

    public companion object {
        public fun classify(
            nr: SyscallNumber,
            arch: Arch,
        ): SupervisedKind {
            if (nr.nr < 0) return Unknown
            return when (nr.nr) {
                arch[Syscall.OPEN], arch[Syscall.OPENAT], arch[Syscall.OPENAT2] -> Open
                // Do NOT alias access/faccessat/faccessat2 to Open: callers parse Open args as O_* / open_how*.
                arch[Syscall.ACCESS], arch[Syscall.FACCESSAT], arch[Syscall.FACCESSAT2] -> Unknown
                arch[Syscall.CONNECT] -> Connect
                arch[Syscall.ACCEPT], arch[Syscall.ACCEPT4] -> Accept
                arch[Syscall.EXECVE], arch[Syscall.EXECVEAT] -> Exec
                arch[Syscall.FORK], arch[Syscall.VFORK], arch[Syscall.CLONE] -> Spawn
                else -> Unknown
            }
        }
    }
}
