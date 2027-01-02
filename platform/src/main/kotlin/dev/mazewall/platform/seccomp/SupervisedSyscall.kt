package dev.mazewall.platform.seccomp

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

/** Parsed, architecture-resolved representation of a `USER_NOTIF` supervised syscall number. */
@MazewallInternal
public sealed interface SupervisedSyscall {
    public val arch: Arch
    public val number: SyscallNumber
    public val kind: SupervisedKind

    @MazewallInternal
    public sealed interface Open : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Open

        @MazewallInternal
        public data class Plain(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Open

        @MazewallInternal
        public data class At(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Open

        @MazewallInternal
        public data class At2(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Open
    }

    @MazewallInternal
    public data class Connect(
        override val arch: Arch,
        override val number: SyscallNumber,
    ) : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Connect
    }

    @MazewallInternal
    public sealed interface Accept : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Accept

        @MazewallInternal
        public data class Plain(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Accept

        @MazewallInternal
        public data class Accept4(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Accept
    }

    @MazewallInternal
    public sealed interface Exec : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Exec

        @MazewallInternal
        public data class Execve(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Exec

        @MazewallInternal
        public data class Execveat(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Exec
    }

    @MazewallInternal
    public sealed interface Spawn : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Spawn

        @MazewallInternal
        public data class Fork(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Spawn

        @MazewallInternal
        public data class Vfork(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Spawn

        @MazewallInternal
        public data class Clone(
            override val arch: Arch,
            override val number: SyscallNumber,
        ) : Spawn
    }

    @MazewallInternal
    public data class Unknown(
        override val arch: Arch,
        override val number: SyscallNumber,
    ) : SupervisedSyscall {
        override val kind: SupervisedKind get() = SupervisedKind.Unknown
    }

    @MazewallInternal
    public companion object {
        /** Parses an `AUDIT_ARCH_*` value and raw syscall number into a typed [SupervisedSyscall]. */
        public fun parse(
            auditArch: Int,
            rawNr: Int,
        ): SupervisedSyscall = parse(Arch.fromAudit(auditArch), SyscallNumber(rawNr))

        /** Parses a resolved [arch] and [nr]; negative numbers (including `-1` unavailable syscalls) always yield [Unknown]. */
        public fun parse(
            arch: Arch,
            nr: SyscallNumber,
        ): SupervisedSyscall {
            if (nr.nr < 0) return Unknown(arch, nr)
            return when (nr.nr) {
                arch[Syscall.OPEN] -> Open.Plain(arch, nr)
                arch[Syscall.OPENAT] -> Open.At(arch, nr)
                arch[Syscall.OPENAT2] -> Open.At2(arch, nr)
                // Do NOT alias access/faccessat/faccessat2 to Open.*: their mode/flags args differ from open(2)/openat2(2).
                arch[Syscall.ACCESS], arch[Syscall.FACCESSAT], arch[Syscall.FACCESSAT2] -> Unknown(arch, nr)
                arch[Syscall.CONNECT] -> Connect(arch, nr)
                arch[Syscall.ACCEPT] -> Accept.Plain(arch, nr)
                arch[Syscall.ACCEPT4] -> Accept.Accept4(arch, nr)
                arch[Syscall.EXECVE] -> Exec.Execve(arch, nr)
                arch[Syscall.EXECVEAT] -> Exec.Execveat(arch, nr)
                arch[Syscall.FORK] -> Spawn.Fork(arch, nr)
                arch[Syscall.VFORK] -> Spawn.Vfork(arch, nr)
                arch[Syscall.CLONE] -> Spawn.Clone(arch, nr)
                else -> Unknown(arch, nr)
            }
        }
    }
}
