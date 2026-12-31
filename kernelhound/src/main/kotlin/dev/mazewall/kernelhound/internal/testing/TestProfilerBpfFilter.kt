package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.BpfActionGroup
import dev.mazewall.seccomp.BpfCustomRule
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfRuleCompiler
import dev.mazewall.seccomp.BpfRuleSet
import dev.mazewall.seccomp.BpfStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Compiles the install-once cBPF filter for `KernelHound`.
 *
 * Traps [TestSyscallCatalog] entries with `SECCOMP_RET_USER_NOTIF` while pre-filtering `futex(2)`
 * in kernel space so only `FUTEX_WAIT` and `FUTEX_WAIT_BITSET` (ignoring `PRIVATE` / `CLOCK_REALTIME`
 * modifier bits) notify the daemon. Control/inspection syscalls (`close`, `ioctl`, `fcntl`, `fstat`,
 * `getsockopt`, `getpeername`, `readlinkat`, `process_vm_readv`, `gettid`, `seccomp`) stay allowed.
 */
internal object TestProfilerBpfFilter {
    internal const val HANDSHAKE_FUTEX_OP: Int = 0x89
    internal const val HANDSHAKE_FUTEX_WAKE_OP: Int = 0x8A
    internal const val HANDSHAKE_FUTEX_VAL: Int = 0x5A4D_5748
    internal const val HANDSHAKE_FUTEX_BITSET: Int = 0x4D57_5453

    private const val ARG_STRIDE_BYTES = 8
    private const val FUTEX_OP_ARG_INDEX = 1
    private const val FUTEX_VAL_ARG_INDEX = 2
    private const val FUTEX_VAL3_ARG_INDEX = 5
    private const val FUTEX_CMD_MASK = 0x7f
    private const val FUTEX_WAIT = 0
    private const val FUTEX_WAIT_BITSET = 9
    private const val MMAP_PROT_ARG_INDEX = 2
    private const val MMAP_FLAGS_ARG_INDEX = 3
    private const val MMAP_FD_ARG_INDEX = 4
    private const val MAP_SHARED = 0x1
    private const val MAP_ANONYMOUS = 0x20
    private const val PROT_WRITE = 0x2
    private const val PROT_EXEC = 0x4
    private const val FD_NEGATIVE_SIGN_BIT = Int.MIN_VALUE

    fun compile(
        arch: Arch,
        jimageFd: Int = -1,
    ): BpfProgram<BpfStatus.Verified> {
        val futexRule = buildFutexRule(arch)
        val mmapRule = buildMmapRule(arch)
        val jimageRules =
            if (jimageFd >= 0) {
                listOfNotNull(
                    buildJimageCloseRule(arch, jimageFd),
                    buildJimageDupRule(arch, jimageFd),
                    buildJimageCloseRangeRule(jimageFd),
                )
            } else {
                emptyList()
            }
        val customRules = listOfNotNull(futexRule, mmapRule) + jimageRules
        val notifyNumbers =
            TestSyscallCatalog.monitored
                .asSequence()
                .filter { it != Syscall.FUTEX && it != Syscall.MMAP }
                .map { it.numberFor(arch) }
                .filter { it >= 0 }
                .distinct()
                .sorted()
                .toList()
        return BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                defaultAction = SeccompAction.ACT_ALLOW,
                customRules = customRules,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_NOTIFY,
                            extraNumbers = notifyNumbers,
                            labelPrefix = "test_notify",
                        ),
                    ),
                enforceJvmFloorDisjointness = false,
            ),
        )
    }

    private fun buildFutexRule(arch: Arch): BpfCustomRule? {
        val futexNr = Syscall.FUTEX.numberFor(arch)
        if (futexNr < 0) return null
        val opOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + FUTEX_OP_ARG_INDEX * ARG_STRIDE_BYTES
        val valOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + FUTEX_VAL_ARG_INDEX * ARG_STRIDE_BYTES
        val val3Offset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + FUTEX_VAL3_ARG_INDEX * ARG_STRIDE_BYTES
        return BpfCustomRule(syscallNumbers = listOf(futexNr), label = "test_futex") {
            val checkRegularLabel = nextLabel("futex_check_regular")
            val notifyLabel = nextLabel("futex_wait_notify")
            val allowLabel = nextLabel("futex_other_allow")
            // Allow only the dedicated Two-Step TSYNC installer handshake futex triplet.
            loadAbsolute(opOffset)
            jumpIfEqual(HANDSHAKE_FUTEX_OP, jf = checkRegularLabel)
            loadAbsolute(valOffset)
            jumpIfEqual(HANDSHAKE_FUTEX_VAL, jf = checkRegularLabel)
            loadAbsolute(val3Offset)
            jumpIfEqual(HANDSHAKE_FUTEX_BITSET, jt = allowLabel, jf = checkRegularLabel)
            mark(checkRegularLabel)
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

    private fun buildMmapRule(arch: Arch): BpfCustomRule? {
        val mmapNr = Syscall.MMAP.numberFor(arch)
        if (mmapNr < 0) return null
        val protOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + MMAP_PROT_ARG_INDEX * ARG_STRIDE_BYTES
        val flagsOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + MMAP_FLAGS_ARG_INDEX * ARG_STRIDE_BYTES
        val fdOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + MMAP_FD_ARG_INDEX * ARG_STRIDE_BYTES
        return BpfCustomRule(syscallNumbers = listOf(mmapNr), label = "test_mmap") {
            val checkFdLabel = nextLabel("mmap_check_fd")
            val allowLabel = nextLabel("mmap_allow")
            loadAbsolute(flagsOffset)
            jumpIfSet(MAP_ANONYMOUS, jt = allowLabel)
            loadAbsolute(protOffset)
            jumpIfSet(PROT_EXEC, jf = checkFdLabel)
            jumpIfSet(PROT_WRITE, jf = allowLabel)
            loadAbsolute(flagsOffset)
            jumpIfSet(MAP_SHARED, jf = allowLabel)
            mark(checkFdLabel)
            loadAbsolute(fdOffset)
            jumpIfSet(FD_NEGATIVE_SIGN_BIT, jt = allowLabel)
            notifyUser()
            mark(allowLabel)
            allow()
        }
    }

    private fun buildJimageCloseRule(
        arch: Arch,
        jimageFd: Int,
    ): BpfCustomRule? {
        val closeNr = Syscall.CLOSE.numberFor(arch)
        if (closeNr < 0) return null
        val fdOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()
        return BpfCustomRule(syscallNumbers = listOf(closeNr), label = "test_jimage_close") {
            val notifyLabel = nextLabel("jimage_close_notify")
            val allowLabel = nextLabel("jimage_close_allow")
            loadAbsolute(fdOffset)
            jumpIfEqual(jimageFd, jt = notifyLabel, jf = allowLabel)
            mark(notifyLabel)
            notifyUser()
            mark(allowLabel)
            allow()
        }
    }

    private fun buildJimageDupRule(
        arch: Arch,
        jimageFd: Int,
    ): BpfCustomRule? {
        val dupNumbers =
            listOf(JimageFdTracker.dup2SyscallNumber(arch), JimageFdTracker.dup3SyscallNumber(arch))
                .filter { it >= 0 }
        if (dupNumbers.isEmpty()) return null
        val newFdOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + ARG_STRIDE_BYTES
        return BpfCustomRule(syscallNumbers = dupNumbers, label = "test_jimage_dup") {
            val notifyLabel = nextLabel("jimage_dup_notify")
            val allowLabel = nextLabel("jimage_dup_allow")
            loadAbsolute(newFdOffset)
            jumpIfEqual(jimageFd, jt = notifyLabel, jf = allowLabel)
            mark(notifyLabel)
            notifyUser()
            mark(allowLabel)
            allow()
        }
    }

    private fun buildJimageCloseRangeRule(jimageFd: Int): BpfCustomRule {
        val firstOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()
        val lastOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + ARG_STRIDE_BYTES
        val flagsOffset = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt() + 2 * ARG_STRIDE_BYTES
        return BpfCustomRule(syscallNumbers = listOf(NativeConstants.SYS_CLOSE_RANGE.toInt()), label = "test_jimage_close_range") {
            val notifyLabel = nextLabel("jimage_cr_notify")
            val allowLabel = nextLabel("jimage_cr_allow")
            loadAbsolute(flagsOffset)
            jumpIfSet(NativeConstants.CLOSE_RANGE_CLOEXEC, jt = allowLabel)
            loadAbsolute(firstOffset)
            jumpIfGreaterThan(jimageFd, jt = allowLabel)
            loadAbsolute(lastOffset)
            jumpIfGreaterThan(jimageFd, jt = notifyLabel)
            jumpIfEqual(jimageFd, jt = notifyLabel, jf = allowLabel)
            mark(notifyLabel)
            notifyUser()
            mark(allowLabel)
            allow()
        }
    }

    /** Compiles a verified allow-all filter used strictly for Step 2 `SECCOMP_FILTER_FLAG_TSYNC`. */
    fun compileDummyAllow(arch: Arch): BpfProgram<BpfStatus.Verified> =
        BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                defaultAction = SeccompAction.ACT_ALLOW,
            ),
        )
}
