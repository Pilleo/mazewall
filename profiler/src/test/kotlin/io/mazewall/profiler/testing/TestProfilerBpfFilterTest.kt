package io.mazewall.profiler.testing

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.internal.testing.TestProfilerBpfFilter
import io.mazewall.profiler.internal.testing.TestSyscallCatalog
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
            if (entry == Syscall.FUTEX) continue
            val nr = entry.numberFor(arch)
            if (nr < 0) continue
            assertEquals(notify, BpfSimulator.simulate(prog.instructions, nr, arch.audit), "Expected USER_NOTIF for ${entry.name} on $arch")
        }
    }

    companion object {
        @JvmStatic
        fun arches(): List<Arch> = Arch.entries
    }
}
