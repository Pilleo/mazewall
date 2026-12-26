package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.Layouts
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.seccomp.BpfBuilder
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStaticVerifier
import io.mazewall.seccomp.BpfStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Compiles the install-once cBPF filter for `TestProfiler`.
 *
 * Traps [ObservedTestSyscall] entries with `SECCOMP_RET_USER_NOTIF` while pre-filtering `futex(2)`
 * in kernel space so only `FUTEX_WAIT` and `FUTEX_WAIT_BITSET` (ignoring `PRIVATE` / `CLOCK_REALTIME`
 * modifier bits) notify the daemon. Control/inspection syscalls (`close`, `ioctl`, `fcntl`, `fstat`,
 * `getsockopt`, `getpeername`, `readlinkat`, `process_vm_readv`, `gettid`, `seccomp`) stay allowed.
 */
internal object TestProfilerBpfFilter {
    private const val ARG_STRIDE_BYTES = 8
    private const val FUTEX_OP_ARG_INDEX = 1
    private const val FUTEX_CMD_MASK = 0x7f
    private const val FUTEX_WAIT = 0
    private const val FUTEX_WAIT_BITSET = 9

    fun compile(arch: Arch): BpfProgram<BpfStatus.Verified> {
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitFutexWaitOnlyFilter(builder, arch)

        val notifyNumbers =
            ObservedTestSyscall.entries
                .asSequence()
                .filter { it != ObservedTestSyscall.FUTEX }
                .map { it.numberFor(arch) }
                .filter { it >= 0 }
                .distinct()
                .sorted()
                .toList()

        val notifyLabel = builder.nextLabel("test_notify")
        val allowLabel = builder.nextLabel("test_allow")
        builder.loadAbsolute(0)
        for (nr in notifyNumbers) {
            builder.jumpIfEqual(nr, jt = notifyLabel)
        }
        builder.jumpUnconditional(allowLabel)
        builder.mark(notifyLabel)
        builder.ret(SeccompAction.ACT_NOTIFY)
        builder.mark(allowLabel)
        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
    }

    /** Compiles a verified allow-all filter used strictly for Step 2 `SECCOMP_FILTER_FLAG_TSYNC`. */
    fun compileDummyAllow(arch: Arch): BpfProgram<BpfStatus.Verified> {
        val program =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()
                .ret(SeccompAction.ACT_ALLOW)
                .build()
        return BpfStaticVerifier.verify(program)
    }

    private fun emitFutexWaitOnlyFilter(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch)
        if (futexNr < 0) return
        val opOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + FUTEX_OP_ARG_INDEX * ARG_STRIDE_BYTES
        builder.expect(futexNr) {
            val notifyLabel = nextLabel("futex_wait_notify")
            val allowLabel = nextLabel("futex_other_allow")
            loadAbsolute(opOffset)
            and(FUTEX_CMD_MASK)
            jumpIfEqual(FUTEX_WAIT, jt = notifyLabel)
            jumpIfEqual(FUTEX_WAIT_BITSET, jt = notifyLabel, jf = allowLabel)
            mark(notifyLabel)
            notifyUser()
            mark(allowLabel)
            allow()
        }
    }
}
