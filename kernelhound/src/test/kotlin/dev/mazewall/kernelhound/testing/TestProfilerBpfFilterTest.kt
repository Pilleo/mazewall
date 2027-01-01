package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.internal.testing.JimageFdTracker
import dev.mazewall.kernelhound.internal.testing.TestProfilerBpfFilter
import dev.mazewall.kernelhound.internal.testing.TestSyscallCatalog
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource

class TestProfilerBpfFilterTest {
    @ParameterizedTest
    @MethodSource("arches")
    fun `BPF filter traps FUTEX_WAIT and FUTEX_WAIT_BITSET while allowing FUTEX_WAKE and JVM control syscalls`(arch: Arch) {
        val prog = TestProfilerBpfFilter.compile(arch)
        val futexNr = Syscall.FUTEX.numberFor(arch)
        val notify = NativeConstants.SECCOMP_RET_USER_NOTIF
        val allow = NativeConstants.SECCOMP_RET_ALLOW

        assertEquals(notify, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 0L)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 128L)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 9L)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 128L or 256L or 9L)))

        assertEquals(allow, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 1L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 129L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, 3L)))

        val handshakeOp = TestProfilerBpfFilter.HANDSHAKE_FUTEX_OP.toLong()
        val handshakeVal = TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL.toLong()
        val handshakeBitset = TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong()
        assertEquals(
            allow,
            BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, handshakeOp, handshakeVal, 0, 0, handshakeBitset)),
            "Handshake futex triplet must be allowed on $arch",
        )
        assertEquals(
            notify,
            BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, handshakeOp, 0L, 0, 0, 0xffff_ffffL)),
            "Normal FUTEX_WAIT_BITSET_PRIVATE must still notify on $arch",
        )
        assertEquals(
            notify,
            BpfSimulator.simulate(prog.instructions, futexNr, arch.audit, longArrayOf(0, handshakeOp, handshakeVal, 0, 0, 0xffff_ffffL)),
            "Mismatched bitset must still notify on $arch",
        )

        val neverTrapped =
            listOf(
                Syscall.CLOSE,
                Syscall.IOCTL,
                Syscall.FCNTL,
                Syscall.FSTAT,
                Syscall.GETSOCKOPT,
                Syscall.GETPEERNAME,
                Syscall.READLINKAT,
                Syscall.PROCESS_VM_READV,
                Syscall.GETTID,
                Syscall.EPOLL_WAIT,
                Syscall.EPOLL_PWAIT,
                Syscall.EPOLL_PWAIT2,
            )
        for (syscall in neverTrapped) {
            val nr = syscall.numberFor(arch)
            if (nr >= 0) {
                assertEquals(allow, BpfSimulator.simulate(prog.instructions, nr, arch.audit), "Must never trap ${syscall.name} on $arch")
            }
        }
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, arch.seccompSyscallNumber, arch.audit), "Must never trap seccomp(2) on $arch")
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `BPF filter traps all non-futex Syscall entries supported on arch`(arch: Arch) {
        val prog = TestProfilerBpfFilter.compile(arch)
        val notify = NativeConstants.SECCOMP_RET_USER_NOTIF
        for (entry in TestSyscallCatalog.monitored) {
            if (entry == Syscall.FUTEX || entry == Syscall.MMAP) continue
            val nr = entry.numberFor(arch)
            if (nr < 0) continue
            assertEquals(notify, BpfSimulator.simulate(prog.instructions, nr, arch.audit), "Expected USER_NOTIF for ${entry.name} on $arch")
        }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `BPF filter allows anonymous and negative-fd mmap while trapping all file-backed mmap including PROT_EXEC`(arch: Arch) {
        val prog = TestProfilerBpfFilter.compile(arch)
        val mmapNr = Syscall.MMAP.numberFor(arch)
        val notify = NativeConstants.SECCOMP_RET_USER_NOTIF
        val allow = NativeConstants.SECCOMP_RET_ALLOW
        val protRead = 0x1L
        val protWrite = 0x2L
        val protExec = 0x4L
        val mapShared = 0x1L
        val mapPrivate = 0x2L
        val mapAnonymous = 0x20L

        assertEquals(allow, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead, mapPrivate or mapAnonymous, -1L, 0)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead or protExec, mapPrivate or mapAnonymous, -1L, 0)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead, mapShared, -1L, 0)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead or protWrite or protExec, mapShared, -1L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead or protExec, mapPrivate, 3L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead or protWrite or protExec, mapPrivate, 3L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead or protWrite or protExec, mapShared, 3L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protWrite or protExec, mapShared, 3L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead, mapShared, 3L, 0)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, mmapNr, arch.audit, longArrayOf(0, 4096, protRead, mapPrivate, 5L, 0)))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `BPF filter traps close, dup2, dup3, and non-cloexec close_range targeting jimageFd`(arch: Arch) {
        val jimageFd = 9
        val prog = TestProfilerBpfFilter.compile(arch, jimageFd = jimageFd)
        val notify = NativeConstants.SECCOMP_RET_USER_NOTIF
        val allow = NativeConstants.SECCOMP_RET_ALLOW
        val closeNr = Syscall.CLOSE.numberFor(arch)
        val dup2Nr = JimageFdTracker.dup2SyscallNumber(arch)
        val dup3Nr = JimageFdTracker.dup3SyscallNumber(arch)
        val closeRangeNr = NativeConstants.SYS_CLOSE_RANGE.toInt()
        val cloexecFlag = NativeConstants.CLOSE_RANGE_CLOEXEC.toLong()

        assertEquals(notify, BpfSimulator.simulate(prog.instructions, closeNr, arch.audit, longArrayOf(jimageFd.toLong())))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, closeNr, arch.audit, longArrayOf(0x1_0000_0009L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeNr, arch.audit, longArrayOf(8L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeNr, arch.audit, longArrayOf(10L)))

        if (dup2Nr >= 0) {
            assertEquals(notify, BpfSimulator.simulate(prog.instructions, dup2Nr, arch.audit, longArrayOf(5L, 9L)))
            assertEquals(allow, BpfSimulator.simulate(prog.instructions, dup2Nr, arch.audit, longArrayOf(9L, 5L)))
            assertEquals(allow, BpfSimulator.simulate(prog.instructions, dup2Nr, arch.audit, longArrayOf(5L, 10L)))
        }
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, dup3Nr, arch.audit, longArrayOf(5L, 9L, NativeConstants.O_CLOEXEC.toLong())))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, dup3Nr, arch.audit, longArrayOf(9L, 5L, 0L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, dup3Nr, arch.audit, longArrayOf(5L, 10L, 0L)))

        assertEquals(notify, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(3L, 0xFFFF_FFFFL, 0L)))
        assertEquals(notify, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(9L, 9L, 0L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(3L, 0xFFFF_FFFFL, cloexecFlag)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(3L, 8L, 0L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(10L, 0xFFFF_FFFFL, 0L)))
        assertEquals(allow, BpfSimulator.simulate(prog.instructions, closeRangeNr, arch.audit, longArrayOf(5L, 3L, 0L)))
    }

    companion object {
        @JvmStatic
        fun arches(): List<Arch> = Arch.entries
    }
}
