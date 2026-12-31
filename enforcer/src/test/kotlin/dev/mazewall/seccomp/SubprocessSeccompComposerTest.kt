@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.nio.file.Path
import java.util.stream.Stream

internal class SubprocessSeccompComposerTest {
    private val parentTgid = 12345
    private val parentPgid = 54321

    private companion object {
        @JvmStatic
        fun arches(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)
    }

    private fun eperm(): Int = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM

    private fun enosys(): Int = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.ENOSYS

    private fun simulate(
        instructions: List<BpfInstruction>,
        arch: Arch,
        syscall: Syscall,
        vararg args: Long,
    ): Int? {
        val nr = syscall.numberFor(arch)
        if (nr < 0) return null
        val fullArgs = LongArray(6) { idx -> args.getOrElse(idx) { 0L } }
        return BpfSimulator.simulate(instructions, nr, arch.audit, fullArgs)
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `rejects wrong arch and x32 ABI and blocks clone3 and namespace clones`(arch: Arch) {
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ).instructions

        val wrongArch = if (arch == Arch.AMD64) Arch.AARCH64 else Arch.AMD64
        assertEquals(
            NativeConstants.SECCOMP_RET_KILL_PROCESS,
            BpfSimulator.simulate(insns, Syscall.GETPID.numberFor(arch), wrongArch.audit),
        )
        if (arch == Arch.AMD64) {
            assertEquals(
                NativeConstants.SECCOMP_RET_KILL_PROCESS,
                BpfSimulator.simulate(insns, 0x40000000 or 1, arch.audit),
            )
            assertEquals(
                NativeConstants.SECCOMP_RET_KILL_PROCESS,
                BpfSimulator.simulate(insns, 512, arch.audit),
            )
        }

        assertEquals(enosys(), simulate(insns, arch, Syscall.CLONE3, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x10000000L)) // CLONE_NEWUSER
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x40000000L)) // CLONE_NEWNET
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x20000000L)) // CLONE_NEWPID
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x00020000L)) // CLONE_NEWNS
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            simulate(insns, arch, Syscall.CLONE, 0x00004111L), // CLONE_VM | CLONE_VFORK | SIGCHLD
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            simulate(insns, arch, Syscall.CLONE, 0x00010000L), // CLONE_THREAD
        )
        assertEquals(eperm(), simulate(insns, arch, Syscall.UNSHARE, 0x10000000L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETNS, 3L, 0L))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `blocks fileless execution, same-UID memory inspection, and high-risk kernel surface while allowing close_range`(arch: Arch) {
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ).instructions

        assertEquals(eperm(), simulate(insns, arch, Syscall.MEMFD_CREATE))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MEMFD_SECRET))
        assertEquals(eperm(), simulate(insns, arch, Syscall.EXECVEAT, 3L, 0L, 0L, 0L, NativeConstants.AT_EMPTY_PATH.toLong()))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.EXECVEAT, -100L, 0L, 0L, 0L, 0L))

        val unconditionalDenials =
            listOf(
                Syscall.PTRACE,
                Syscall.PROCESS_VM_READV,
                Syscall.PROCESS_VM_WRITEV,
                Syscall.PIDFD_OPEN,
                Syscall.PIDFD_GETFD,
                Syscall.KCMP,
                Syscall.PROCESS_MADVISE,
                Syscall.PROCESS_MRELEASE,
                Syscall.MOVE_PAGES,
                Syscall.MIGRATE_PAGES,
                Syscall.GET_MEMPOLICY,
                Syscall.SHMGET,
                Syscall.SHMAT,
                Syscall.SHMCTL,
                Syscall.PIDFD_SEND_SIGNAL,
                Syscall.TKILL,
                Syscall.RT_SIGQUEUEINFO,
                Syscall.RT_TGSIGQUEUEINFO,
                Syscall.SETSID,
                Syscall.IOPRIO_SET,
                Syscall.IO_URING_SETUP,
                Syscall.IO_URING_ENTER,
                Syscall.IO_URING_REGISTER,
                Syscall.BPF,
                Syscall.PERF_EVENT_OPEN,
                Syscall.USERFAULTFD,
                Syscall.KEYCTL,
                Syscall.ADD_KEY,
                Syscall.REQUEST_KEY,
                Syscall.MOUNT,
                Syscall.UMOUNT2,
                Syscall.MOVE_MOUNT,
                Syscall.FSOPEN,
                Syscall.OPEN_TREE,
                Syscall.PIVOT_ROOT,
                Syscall.CHROOT,
            )
        for (syscall in unconditionalDenials) {
            if (syscall.numberFor(arch) >= 0) {
                assertEquals(eperm(), simulate(insns, arch, syscall), "Expected EPERM for $syscall on $arch")
            }
        }
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(insns, NativeConstants.SYS_CLOSE_RANGE.toInt(), arch.audit),
        )
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `blocks parent signaling including 64-bit upper-word bypass, PGID re-entry, and resource DoS`(arch: Arch) {
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ).instructions

        // kill
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, parentTgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (1L shl 32) or parentTgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, 0L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, -1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (-parentPgid).toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (1L shl 32) or ((-parentPgid).toLong() and 0xFFFFFFFFL), 9L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.KILL, 77777L, 15L))

        // Extra SysV/POSIX IPC syscalls blocked
        for (extra in dev.mazewall.platform.syscall.SyscallGroups.IPC_ALL) {
            val nr = extra.numberFor(arch)
            if (nr >= 0) {
                assertEquals(eperm(), BpfSimulator.simulate(insns, nr, arch.audit), "Expected EPERM for ${extra.linuxName} on ${arch.name}")
            }
        }

        // tgkill
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, parentTgid.toLong(), 1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, (1L shl 32) or parentTgid.toLong(), 1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, 0L, 1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, 0x80000000L, 1L, 9L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.TGKILL, 77777L, 77777L, 9L))

        // setpgid
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SETPGID, 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPGID, 0L, parentPgid.toLong()))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPGID, 77777L, 0L))

        // resource & scheduler DoS
        val selfOnly = listOf(Syscall.PRLIMIT64, Syscall.SCHED_SETAFFINITY, Syscall.SCHED_SETSCHEDULER, Syscall.SCHED_SETPARAM, Syscall.SCHED_SETATTR)
        for (syscall in selfOnly) {
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, syscall, 0L))
            assertEquals(eperm(), simulate(insns, arch, syscall, parentTgid.toLong()))
            assertEquals(eperm(), simulate(insns, arch, syscall, 1L shl 32 or parentTgid.toLong()))
        }
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SETPRIORITY, 0L, 0L, 10L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPRIORITY, 0L, parentTgid.toLong(), 10L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPRIORITY, 1L, 0L, 10L))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `enforces socket family, type, protocol, BIND_TCP, and PreConnectedProxy confinement`(arch: Arch) {
        val strictPolicies =
            listOf(
                ProcessNetworkPolicy.DenyAll,
                ProcessNetworkPolicy.PreConnectedProxy.SocketPair,
                ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(Path.of("/tmp/proxy.sock")),
            )
        for (policy in strictPolicies) {
            val insns =
                SubprocessSeccompComposer
                    .compile(arch, parentTgid, parentPgid, policy, ProcessDegradedPolicy.STRICT)
                    .instructions
            assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKET, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SOCKETPAIR, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
            assertEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                simulate(
                    insns,
                    arch,
                    Syscall.SOCKETPAIR,
                    NativeConstants.AF_UNIX.toLong(),
                    (NativeConstants.SOCK_SEQPACKET or NativeConstants.SOCK_CLOEXEC).toLong(),
                    0L,
                ),
            )
            assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKETPAIR, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKETPAIR, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_RAW.toLong(), 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKETPAIR, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.CONNECT, 3L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.BIND, 3L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.LISTEN, 3L, 1L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.ACCEPT, 3L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.ACCEPT4, 3L, 0L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SENDMSG, 3L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SENDMMSG, 3L, 0L, 0L, 0L))
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SENDTO, 3L, 0L, 1L, 0L, 0L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SENDTO, 3L, 0L, 1L, 0L, 0x1000L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SENDTO, 3L, 0L, 1L, 0L, 0x1_0000_0000L, 0L))
            assertEquals(eperm(), simulate(insns, arch, Syscall.SENDTO, 3L, 0L, 1L, 0L, 0L, 16L))
        }

        val tcpStrict =
            SubprocessSeccompComposer
                .compile(arch, parentTgid, parentPgid, ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), ProcessDegradedPolicy.STRICT)
                .instructions
        val streamWithFlags = (NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC or NativeConstants.SOCK_NONBLOCK).toLong()
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), streamWithFlags, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_INET6.toLong(), streamWithFlags, NativeConstants.IPPROTO_TCP.toLong()))
        assertEquals(eperm(), simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_UNIX.toLong(), 1L, 0L))
        assertEquals(eperm(), simulate(tcpStrict, arch, Syscall.SOCKETPAIR, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L))
        assertEquals(eperm(), simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L))
        assertEquals(eperm(), simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 132L)) // IPPROTO_SCTP
        assertEquals(eperm(), simulate(tcpStrict, arch, Syscall.SOCKET, NativeConstants.AF_NETLINK.toLong(), NativeConstants.SOCK_RAW.toLong(), 0L))

        val tcpBestEffort =
            SubprocessSeccompComposer
                .compile(arch, parentTgid, parentPgid, ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                .instructions
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(tcpBestEffort, arch, Syscall.SOCKET, NativeConstants.AF_UNIX.toLong(), 1L, 0L))

        val unrestricted =
            SubprocessSeccompComposer
                .compile(arch, parentTgid, parentPgid, ProcessNetworkPolicy.Unrestricted, ProcessDegradedPolicy.STRICT)
                .instructions
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            simulate(unrestricted, arch, Syscall.SOCKET, NativeConstants.AF_NETLINK.toLong(), (NativeConstants.SOCK_RAW or NativeConstants.SOCK_CLOEXEC).toLong(), 0L),
        )
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(unrestricted, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L))
        assertEquals(eperm(), simulate(unrestricted, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), (NativeConstants.SOCK_RAW or NativeConstants.SOCK_CLOEXEC).toLong(), 0L))
        assertEquals(eperm(), simulate(unrestricted, arch, Syscall.SOCKET, NativeConstants.AF_INET6.toLong(), NativeConstants.SOCK_RAW.toLong(), 0L))
        assertEquals(eperm(), simulate(unrestricted, arch, Syscall.SOCKET, 17L, NativeConstants.SOCK_RAW.toLong(), 0L)) // AF_PACKET
        assertEquals(eperm(), simulate(unrestricted, arch, Syscall.SOCKET, 40L, NativeConstants.SOCK_STREAM.toLong(), 0L)) // AF_VSOCK
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `blocks fcntl and ioctl async SIGIO signaling while keeping normal fd ops and non-async flags allowed`(arch: Arch) {
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ).instructions

        val blockedFcntlCmds =
            listOf(
                NativeConstants.F_SETOWN.toLong(),
                NativeConstants.F_SETSIG.toLong(),
                NativeConstants.F_SETOWN_EX.toLong(),
                NativeConstants.F_SETLEASE.toLong(),
                NativeConstants.F_NOTIFY.toLong(),
                (1L shl 32) or NativeConstants.F_SETOWN.toLong(),
            )
        for (cmd in blockedFcntlCmds) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.FCNTL, 3L, cmd, parentTgid.toLong()), "Expected EPERM for cmd=$cmd")
        }
        assertEquals(
            eperm(),
            simulate(insns, arch, Syscall.FCNTL, 3L, NativeConstants.F_SETFL.toLong(), NativeConstants.O_ASYNC.toLong()),
        )
        assertEquals(
            eperm(),
            simulate(
                insns,
                arch,
                Syscall.FCNTL,
                3L,
                NativeConstants.F_SETFL.toLong(),
                NativeConstants.O_NONBLOCK or NativeConstants.O_ASYNC.toLong(),
            ),
        )
        assertEquals(
            eperm(),
            simulate(
                insns,
                arch,
                Syscall.FCNTL,
                3L,
                (1L shl 32) or NativeConstants.F_SETFL.toLong(),
                NativeConstants.O_ASYNC.toLong(),
            ),
        )

        val allowedFcntlCmds =
            listOf(
                NativeConstants.F_GETFD.toLong() to 0L,
                NativeConstants.F_SETFD.toLong() to NativeConstants.FD_CLOEXEC.toLong(),
                NativeConstants.F_GETFL.toLong() to 0L,
                NativeConstants.F_DUPFD_CLOEXEC.toLong() to 4L,
                NativeConstants.F_SETFL.toLong() to NativeConstants.O_NONBLOCK,
            )
        for ((cmd, arg) in allowedFcntlCmds) {
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.FCNTL, 3L, cmd, arg), "Expected ALLOW for cmd=$cmd")
        }

        val blockedIoctls =
            listOf(
                NativeConstants.FIOSETOWN.toLong(),
                NativeConstants.SIOCSPGRP.toLong(),
                NativeConstants.FIOASYNC.toLong(),
                (1L shl 32) or NativeConstants.FIOSETOWN.toLong(),
            )
        for (req in blockedIoctls) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, req, 0L), "Expected EPERM for ioctl=$req")
        }

        val allowedIoctls =
            listOf(
                NativeConstants.TCGETS.toLong(),
                NativeConstants.FIONREAD.toLong(),
                NativeConstants.FIONBIO.toLong(),
                NativeConstants.FIOCLEX.toLong(),
            )
        for (req in allowedIoctls) {
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.IOCTL, 3L, req, 0L), "Expected ALLOW for ioctl=$req")
        }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `additionalProtectedTargets blocks signaling both host and helper and denyChildProcessFork restricts non-thread forks`(arch: Arch) {
        val hostTgid = 22222
        val hostPgid = 22200
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                    additionalProtectedTargets = listOf(ProtectedProcessTarget(hostTgid, hostPgid)),
                    denyChildProcessFork = true,
                ).instructions

        // Helper target blocked
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, parentTgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (-parentPgid).toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, parentTgid.toLong(), parentTgid.toLong(), 9L))

        // Host JVM target blocked
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, hostTgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (-hostPgid).toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, hostTgid.toLong(), hostTgid.toLong(), 9L))

        // Unrelated target still allowed
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.KILL, 99999L, 9L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.TGKILL, 99999L, 99999L, 9L))

        // denyChildProcessFork blocks fork, vfork (when present on arch), and non-thread/non-vfork clone while allowing CLONE_THREAD and posix_spawn's CLONE_VM|CLONE_VFORK
        if (Syscall.FORK.numberFor(arch) >= 0) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.FORK))
        }
        if (Syscall.VFORK.numberFor(arch) >= 0) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.VFORK))
        }
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 17L)) // SIGCHLD without CLONE_THREAD
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x00000111L)) // CLONE_VM | SIGCHLD without CLONE_VFORK
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, 0x00004111L)) // CLONE_VM | CLONE_VFORK | SIGCHLD
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, 0x00010F00L)) // CLONE_THREAD
        // High 32 bits non-zero on clone flags rejected
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, (1L shl 32) or 0x00010000L))
        // Static cBPF fallback allows setpgid(0, 0) for posix_spawn POSIX_SPAWN_SETPGROUP while blocking setpgid(0, parentPgid)
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SETPGID, 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPGID, 0L, parentPgid.toLong()))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `mediateForkWithUserNotif routes CLONE_VM_VFORK and optional initial execve to USER_NOTIF while keeping CLONE_THREAD allowed`(arch: Arch) {
        val withExecGate =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                    denyChildProcessFork = true,
                    forkMediation = ForkMediationOptions(enabled = true, gateInitialExec = true),
                ).instructions

        assertEquals(enosys(), simulate(withExecGate, arch, Syscall.CLONE3, 0L))
        if (Syscall.FORK.numberFor(arch) >= 0) {
            assertEquals(eperm(), simulate(withExecGate, arch, Syscall.FORK))
        }
        if (Syscall.VFORK.numberFor(arch) >= 0) {
            assertEquals(eperm(), simulate(withExecGate, arch, Syscall.VFORK))
        }
        assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, simulate(withExecGate, arch, Syscall.SETPGID, 0L, 0L))
        assertEquals(eperm(), simulate(withExecGate, arch, Syscall.CLONE, (1L shl 32) or 0x00004111L))
        assertEquals(eperm(), simulate(withExecGate, arch, Syscall.CLONE, 17L)) // SIGCHLD only
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(withExecGate, arch, Syscall.CLONE, 0x00010F00L)) // CLONE_THREAD
        assertEquals(
            NativeConstants.SECCOMP_RET_USER_NOTIF,
            simulate(withExecGate, arch, Syscall.CLONE, 0x00004111L), // CLONE_VM | CLONE_VFORK | SIGCHLD
        )
        assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, simulate(withExecGate, arch, Syscall.EXECVE, 0L, 0L, 0L))
        assertEquals(
            NativeConstants.SECCOMP_RET_USER_NOTIF,
            simulate(withExecGate, arch, Syscall.EXECVEAT, -100L, 0L, 0L, 0L, 0L),
        )
        assertEquals(
            eperm(),
            simulate(withExecGate, arch, Syscall.EXECVEAT, 3L, 0L, 0L, 0L, NativeConstants.AT_EMPTY_PATH.toLong()),
        )

        val withoutExecGate =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = parentTgid,
                    parentPgid = parentPgid,
                    networkPolicy = ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                    denyChildProcessFork = true,
                    forkMediation = ForkMediationOptions(enabled = true, gateInitialExec = false),
                ).instructions
        assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, simulate(withoutExecGate, arch, Syscall.CLONE, 0x00004111L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(withoutExecGate, arch, Syscall.EXECVE, 0L, 0L, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(withoutExecGate, arch, Syscall.EXECVEAT, -100L, 0L, 0L, 0L, 0L))
        assertEquals(
            eperm(),
            simulate(withoutExecGate, arch, Syscall.EXECVEAT, 3L, 0L, 0L, 0L, NativeConstants.AT_EMPTY_PATH.toLong()),
        )
    }

    @Test
    fun `SeccompComposerPrimitives denylist sets include expected kernel and fs mutation syscalls`() {
        val kernelDenylist = SeccompComposerPrimitives.CROSS_PROCESS_AND_KERNEL_SURFACE_SYSCALLS
        assertTrue(Syscall.BPF in kernelDenylist)
        assertTrue(Syscall.KEYCTL in kernelDenylist)
        assertTrue(Syscall.PERSONALITY in kernelDenylist)
        assertTrue(Syscall.USERFAULTFD in kernelDenylist)

        val fsDenylist = SeccompComposerPrimitives.READ_ONLY_FS_MUTATION_SYSCALLS
        assertTrue(Syscall.UNLINKAT in fsDenylist)
        assertTrue(Syscall.RENAMEAT2 in fsDenylist)
        assertTrue(Syscall.CREAT in fsDenylist)
        assertTrue(Syscall.TRUNCATE in fsDenylist)
    }
}
