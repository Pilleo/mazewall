package io.mazewall.platform.seccomp

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch

/**
 * Reference interpreter for compiled seccomp-BPF programs.
 *
 * This is the SINGLE ORACLE for filter semantics: unit tests, the differential
 * kernel-vs-simulator integration suite (issue-20260823-171500), and future runtime
 * self-verification all derive expected verdicts from here. It lives in production code so that
 * `:profiler` and any self-check feature share exactly one semantic definition with the tests.
 *
 * Semantics implemented (classic BPF as consumed by seccomp(2)):
 * - `LD_ABS` reads from the seccomp_data buffer (offset 0: nr, offset 4: arch).
 * - `JEQ`/`JSET`/`JGT` compare against K; jump offsets live in jt/jf.
 * - `JA` jumps by **K** (NOT by jt — see issue-20260823-140500).
 * - `RET` returns the seccomp action.
 */
@MazewallInternal
public object BpfSimulator {
    public const val SECCOMP_DATA_NR_OFFSET: Int = 0
    public const val SECCOMP_DATA_ARCH_OFFSET: Int = 4

    /**
     * Executes [program] against a synthetic seccomp_data containing [syscallNr] and [auditToken].
     *
     * @return the resulting seccomp action constant, or null if execution ran past the end of the
     *         program without a RET (a kernel verifier would have rejected such a program; the
     *         simulator surfaces it instead of guessing).
     */
    public fun simulate(
        program: List<BpfInstruction>,
        syscallNr: Int,
        auditToken: Int,
        args: LongArray = LongArray(6),
    ): Int? {
        var pc = 0
        var accumulator = 0
        while (pc < program.size) {
            val inst = program[pc]
            when (inst.code) {
                0x20.toShort() -> { // BPF_LD | BPF_W | BPF_ABS
                    accumulator = loadSeccompDataWord(inst.k, syscallNr, auditToken, args, pc)
                    pc++
                }
                0x15.toShort() -> pc += jumpOffset(accumulator == inst.k, inst) // BPF_JMP | BPF_JEQ | BPF_K
                0x25.toShort() -> pc += jumpOffset(unsignedValue(accumulator) > unsignedValue(inst.k), inst) // BPF_JMP | BPF_JGT | BPF_K
                0x45.toShort() -> pc += jumpOffset((unsignedValue(accumulator) and unsignedValue(inst.k)) != 0L, inst) // BPF_JMP | BPF_JSET | BPF_K
                0x05.toShort() -> pc += inst.k + 1 // BPF_JMP | BPF_JA
                0x54.toShort() -> { // BPF_ALU | BPF_AND | BPF_K
                    accumulator = accumulator and inst.k
                    pc++
                }
                0x06.toShort() -> return inst.k // BPF_RET | BPF_K
                else -> error("BpfSimulator does not implement opcode 0x${inst.code.toUByte().toString(16)} at pc=$pc")
            }
        }
        return null
    }

    private fun loadSeccompDataWord(
        offset: Int,
        syscallNr: Int,
        auditToken: Int,
        args: LongArray,
        pc: Int,
    ): Int =
        when {
            offset == SECCOMP_DATA_NR_OFFSET -> syscallNr
            offset == SECCOMP_DATA_ARCH_OFFSET -> auditToken
            offset >= SECCOMP_DATA_ARGS_OFFSET && offset < SECCOMP_DATA_ARGS_OFFSET + 48 -> {
                // seccomp_data.args[i] are native-endian u64 at 8-byte strides;
                // hi/lo word selection matches the emitting compiler's layout.
                val idx = (offset - SECCOMP_DATA_ARGS_OFFSET) / 8
                val shift = if ((offset - SECCOMP_DATA_ARGS_OFFSET) % 8 == 4) 32 else 0
                ((args.getOrElse(idx) { 0L } ushr shift) and 0xFFFFFFFFL).toInt()
            }
            else -> error("BpfSimulator cannot load seccomp_data offset $offset at pc=$pc")
        }

    private fun jumpOffset(
        condition: Boolean,
        inst: BpfInstruction,
    ): Int = if (condition) inst.jt + 1 else inst.jf + 1

    private fun unsignedValue(value: Int): Long = value.toLong() and 0xFFFFFFFFL

    /** Convenience overload resolving the audit token from [arch]. */
    public fun simulate(
        program: List<BpfInstruction>,
        syscallNr: Int,
        arch: Arch,
    ): Int? = simulate(program, syscallNr, arch.audit)

    public const val SECCOMP_DATA_ARGS_OFFSET: Int = 16
}

/**
 * Canonical syscall probe matrix for differential filter verification (issue-20260823-171500 /
 * issue-20260823-172100). Shared by `:enforcer` kernel-differential tests and `:profiler`
 * verdict-mapping tests so both modules probe identical NRs.
 */
@MazewallInternal
public object SyscallProbeMatrix {
    public data class Probe(
        val nr: Int,
        val label: String,
    )

    /** Beyond any real syscall number on supported architectures: guaranteed-unmatched probes. */
    public const val SYNTHETIC_MID_NR: Int = 999
    public const val SYNTHETIC_HIGH_NR: Int = 8888

    /**
     * Architecture-independent structural probes every compiled filter must decide on.
     *
     * @param arch target CPU architecture used to resolve architecture-specific syscall numbers.
     * @param excludedNrs probes whose NR is named by the policy under test (or force-manipulated,
     *        e.g. ioctl in profiling mode) must be skipped here — structural probes are only
     *        meaningful as *unmatched* decisions.
     */
    public fun structural(
        arch: Arch,
        excludedNrs: Set<Int> = emptySet(),
    ): List<Probe> =
        buildList {
        add(Probe(0, "nr-zero-edge"))
        add(Probe(arch.getpid, "low-real"))
        add(Probe(SYNTHETIC_MID_NR, "synthetic-mid"))
        add(Probe(arch.pidfdGetFd, "high-real"))
        add(Probe(SYNTHETIC_HIGH_NR, "synthetic-high"))
    }.filter { it.nr !in excludedNrs }

    /** Probes for every syscall explicitly named by the policy (matched decisions). */
    public fun matched(nrs: Collection<Int>): List<Probe> = nrs.filter { it >= 0 }.map { Probe(it, "policy-nr-$it") }
}
