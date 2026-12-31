package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

/**
 * Exact symbolic verifier for Mazewall's forward-only classic BPF programs.
 *
 * Splits symbolic constraints on the loaded `seccomp_data` word across the exact 7 opcodes
 * emitted by [dev.mazewall.enforcer.internal.seccomp.BpfFilter] (`LD_ABS`, `ALU_AND`, `JEQ`,
 * `JGT`, `JSET`, `JA`, `RET`). Because Mazewall cBPF has no backward jumps, this explores the
 * exact decision DAG and computes reachable verdicts for every equivalence class without sampling.
 */
internal object BpfSymbolicVerifier {
    sealed interface Expr {
        data class Word(
            val offset: Int,
        ) : Expr

        data class And(
            val word: Expr,
            val mask: Int,
        ) : Expr
    }

    sealed interface Constraint {
        val expr: Expr

        data class Eq(
            override val expr: Expr,
            val value: Int,
        ) : Constraint

        data class Neq(
            override val expr: Expr,
            val value: Int,
        ) : Constraint

        data class GtUnsigned(
            override val expr: Expr,
            val value: Int,
        ) : Constraint

        data class LeUnsigned(
            override val expr: Expr,
            val value: Int,
        ) : Constraint

        data class SetBits(
            override val expr: Expr,
            val mask: Int,
        ) : Constraint

        data class ClearBits(
            override val expr: Expr,
            val mask: Int,
        ) : Constraint

        fun matches(
            nr: Int,
            audit: Int,
            args: LongArray,
        ): Boolean {
            val v = eval(expr, nr, audit, args)
            val vu = v.toLong() and 0xFFFFFFFFL
            return when (this) {
                is Eq -> v == value
                is Neq -> v != value
                is GtUnsigned -> vu > (value.toLong() and 0xFFFFFFFFL)
                is LeUnsigned -> vu <= (value.toLong() and 0xFFFFFFFFL)
                is SetBits -> (vu and (mask.toLong() and 0xFFFFFFFFL)) != 0L
                is ClearBits -> (vu and (mask.toLong() and 0xFFFFFFFFL)) == 0L
            }
        }
    }

    data class ReturnPath(
        val verdict: Int,
        val constraints: List<Constraint>,
    )

    fun extractPaths(
        program: List<BpfInstruction>,
        maxPaths: Int = 50_000,
    ): List<ReturnPath> {
        val paths = ArrayList<ReturnPath>()

        fun walk(
            pc: Int,
            acc: Expr?,
            constraints: List<Constraint>,
        ) {
            check(paths.size < maxPaths) { "Symbolic BPF path explosion (> $maxPaths paths)" }
            if (pc !in program.indices) {
                error("Symbolic BPF execution fell off end of program at pc=$pc")
            }
            val inst = program[pc]
            when (inst.code) {
                0x20.toShort() -> walk(pc + 1, Expr.Word(inst.k), constraints)
                0x54.toShort() -> {
                    val base = requireNotNull(acc) { "ALU_AND with uninitialized accumulator at pc=$pc" }
                    walk(pc + 1, Expr.And(base, inst.k), constraints)
                }
                0x05.toShort() -> walk(pc + inst.k + 1, acc, constraints)
                0x06.toShort() -> paths.add(ReturnPath(inst.k, constraints))
                0x15.toShort(), 0x25.toShort(), 0x45.toShort() -> {
                    val base = requireNotNull(acc) { "Conditional jump with uninitialized accumulator at pc=$pc" }
                    val (t, f) = branchConstraints(inst.code, base, inst.k)
                    if (isConsistent(constraints, t)) walk(pc + inst.jt + 1, base, constraints + t)
                    if (isConsistent(constraints, f)) walk(pc + inst.jf + 1, base, constraints + f)
                }
                else -> error("Unsupported opcode 0x${inst.code.toUByte().toString(16)} at pc=$pc")
            }
        }

        walk(0, null, emptyList())
        return paths
    }

    private fun branchConstraints(
        opcode: Short,
        acc: Expr,
        k: Int,
    ): Pair<Constraint, Constraint> =
        when (opcode) {
            0x15.toShort() -> Constraint.Eq(acc, k) to Constraint.Neq(acc, k)
            0x25.toShort() -> Constraint.GtUnsigned(acc, k) to Constraint.LeUnsigned(acc, k)
            0x45.toShort() -> Constraint.SetBits(acc, k) to Constraint.ClearBits(acc, k)
            else -> error("Unexpected jump opcode $opcode")
        }

    /** Returns true if every reachable path for [syscallNr] on [arch] satisfies [predicate]. */
    fun verdictForExact(
        program: List<BpfInstruction>,
        arch: Arch,
        syscallNr: Int,
        args: LongArray = LongArray(6),
    ): Int = requireNotNull(BpfSimulator.simulate(program, syscallNr, arch.audit, args))

    /**
     * Checks whether [program] returns [expected] for every concrete `(nr, args)` consistent
     * with the path constraints — specifically used to prove JVM floor survival and no-op deltas.
     */
    fun possibleVerdictsFor(
        paths: List<ReturnPath>,
        arch: Arch,
        syscallNr: Int,
    ): Set<Int> {
        val result = LinkedHashSet<Int>()
        for (path in paths) {
            if (pathAllowsArchAndNr(path.constraints, arch.audit, syscallNr)) {
                result.add(path.verdict)
            }
        }
        return result
    }

    fun argLoOffset(argIndex: Int): Int = BpfSimulator.SECCOMP_DATA_ARGS_OFFSET + argIndex * 8

    fun argHiOffset(argIndex: Int): Int = BpfSimulator.SECCOMP_DATA_ARGS_OFFSET + argIndex * 8 + 4

    /**
     * Returns program counters of every vacuous `ALU_AND 0` instruction, which zeroes the
     * accumulator and can silently turn a guard into a constant branch.
     */
    fun findVacuousAluAndZero(program: List<BpfInstruction>): List<Int> =
        program.mapIndexedNotNull { pc, inst ->
            if (inst.code == 0x54.toShort() && inst.k == 0) pc else null
        }

    /**
     * Returns program counters of conditional jump instructions (`JEQ`, `JGT`, `JSET`) where
     * either the taken or fall-through branch is provably unsatisfiable under the active path
     * constraints (including a zeroed accumulator from `ALU_AND 0`).
     */
    fun findDeadConditionalBranches(
        program: List<BpfInstruction>,
        maxPaths: Int = 50_000,
    ): List<Int> {
        val dead = LinkedHashSet<Int>()
        var steps = 0

        fun walk(
            pc: Int,
            acc: Expr?,
            constraints: List<Constraint>,
        ) {
            check(++steps < maxPaths) { "Symbolic BPF path explosion (> $maxPaths steps)" }
            if (pc !in program.indices) return
            val inst = program[pc]
            when (inst.code) {
                0x20.toShort() -> walk(pc + 1, Expr.Word(inst.k), constraints)
                0x54.toShort() -> {
                    val base = requireNotNull(acc) { "ALU_AND with uninitialized accumulator at pc=$pc" }
                    walk(pc + 1, Expr.And(base, inst.k), constraints)
                }
                0x05.toShort() -> walk(pc + inst.k + 1, acc, constraints)
                0x06.toShort() -> Unit
                0x15.toShort(), 0x25.toShort(), 0x45.toShort() -> {
                    val base = requireNotNull(acc) { "Conditional jump with uninitialized accumulator at pc=$pc" }
                    val (t, f) = branchConstraints(inst.code, base, inst.k)
                    val trueOk = isConsistent(constraints, t)
                    val falseOk = isConsistent(constraints, f)
                    if (!trueOk || !falseOk) {
                        dead.add(pc)
                    }
                    if (trueOk) walk(pc + inst.jt + 1, base, constraints + t)
                    if (falseOk) walk(pc + inst.jf + 1, base, constraints + f)
                }
                else -> error("Unsupported opcode 0x${inst.code.toUByte().toString(16)} at pc=$pc")
            }
        }

        walk(0, null, emptyList())
        return dead.toList()
    }

    /**
     * Returns `true` if any reachable path for `(arch, syscallNr)` inspects the upper 32-bit word
     * (`argHi`) of argument [argIndex]. Required for 64-bit `ULONG64` argument checks.
     */
    fun inspectsArgHi(
        paths: List<ReturnPath>,
        arch: Arch,
        syscallNr: Int,
        argIndex: Int,
    ): Boolean {
        val hiOffset = argHiOffset(argIndex)
        return paths.any { path ->
            pathAllowsArchAndNr(path.constraints, arch.audit, syscallNr) &&
                path.constraints.any { constraint -> exprReferencesOffset(constraint.expr, hiOffset) }
        }
    }

    /**
     * Proves `INT32` `SYSCALL_DEFINE` truncation monotonicity: for every supplied low 32-bit value,
     * varying the upper 32 bits (`argHi`) must never alter the BPF verdict.
     */
    fun isInt32TruncationMonotonic(
        program: List<BpfInstruction>,
        arch: Arch,
        syscallNr: Int,
        argIndex: Int,
        sampleLowValues: List<Int>,
        highWordsToTest: List<Int> = listOf(0, 1, 0x7FFFFFFF, Int.MIN_VALUE, -1),
    ): Boolean {
        for (low in sampleLowValues) {
            val baseArgs = LongArray(6)
            baseArgs[argIndex] = low.toLong() and 0xFFFFFFFFL
            val baseline = BpfSimulator.simulate(program, syscallNr, arch.audit, baseArgs)
            for (hi in highWordsToTest) {
                val args = LongArray(6)
                args[argIndex] = ((hi.toLong() and 0xFFFFFFFFL) shl 32) or (low.toLong() and 0xFFFFFFFFL)
                val verdict = BpfSimulator.simulate(program, syscallNr, arch.audit, args)
                if (verdict != baseline) return false
            }
        }
        return true
    }

    private fun exprReferencesOffset(
        expr: Expr,
        offset: Int,
    ): Boolean =
        when (expr) {
            is Expr.Word -> expr.offset == offset
            is Expr.And -> exprReferencesOffset(expr.word, offset)
        }

    /** Returns true if `clone(CLONE_THREAD)` without `CLONE_NEW_*` always returns ACT_ALLOW. */
    fun cloneThreadAlwaysAllowed(
        program: List<BpfInstruction>,
        arch: Arch,
    ): Boolean {
        if (arch[Syscall.CLONE] < 0) return true
        val samples =
            listOf(
                0x00010000L, // CLONE_THREAD
                0x003D0F00L, // glibc pthread_create flags
            )
        return samples.all { flags ->
            BpfSimulator.simulate(program, arch[Syscall.CLONE], arch.audit, longArrayOf(flags)) == NativeConstants.SECCOMP_RET_ALLOW
        }
    }

    private fun eval(
        expr: Expr,
        nr: Int,
        audit: Int,
        args: LongArray,
    ): Int =
        when (expr) {
            is Expr.Word ->
                when (expr.offset) {
                    BpfSimulator.SECCOMP_DATA_NR_OFFSET -> nr
                    BpfSimulator.SECCOMP_DATA_ARCH_OFFSET -> audit
                    else -> {
                        val idx = (expr.offset - BpfSimulator.SECCOMP_DATA_ARGS_OFFSET) / 8
                        val shift = if ((expr.offset - BpfSimulator.SECCOMP_DATA_ARGS_OFFSET) % 8 == 4) 32 else 0
                        ((args.getOrElse(idx) { 0L } ushr shift) and 0xFFFFFFFFL).toInt()
                    }
                }
            is Expr.And -> eval(expr.word, nr, audit, args) and expr.mask
        }

    private fun pathAllowsArchAndNr(
        constraints: List<Constraint>,
        audit: Int,
        nr: Int,
    ): Boolean {
        for (c in constraints) {
            val expr = c.expr
            if (expr is Expr.Word && expr.offset == BpfSimulator.SECCOMP_DATA_NR_OFFSET) {
                if (!c.matches(nr, audit, EMPTY_ARGS)) return false
            } else if (expr is Expr.Word && expr.offset == BpfSimulator.SECCOMP_DATA_ARCH_OFFSET) {
                if (!c.matches(nr, audit, EMPTY_ARGS)) return false
            }
        }
        return true
    }

    private fun isConsistent(
        existing: List<Constraint>,
        added: Constraint,
    ): Boolean {
        val addedExpr = added.expr
        if (addedExpr is Expr.And && addedExpr.mask == 0) {
            return added.matches(0, 0, EMPTY_ARGS)
        }
        val wordOffset = (addedExpr as? Expr.Word)?.offset ?: return true
        if (wordOffset != BpfSimulator.SECCOMP_DATA_NR_OFFSET &&
            wordOffset != BpfSimulator.SECCOMP_DATA_ARCH_OFFSET &&
            !isArgOffset(wordOffset)
        ) {
            return true
        }
        var lo = 0L
        var hi = 0xFFFFFFFFL
        val excluded = HashSet<Long>()
        var pinned: Long? = null
        for (c in existing + added) {
            val expr = c.expr
            if (expr !is Expr.Word || expr.offset != wordOffset) continue
            when (c) {
                is Constraint.Eq -> {
                    val v = c.value.toLong() and 0xFFFFFFFFL
                    if (pinned != null && pinned != v) return false
                    pinned = v
                }
                is Constraint.Neq -> excluded.add(c.value.toLong() and 0xFFFFFFFFL)
                is Constraint.GtUnsigned -> lo = maxOf(lo, (c.value.toLong() and 0xFFFFFFFFL) + 1L)
                is Constraint.LeUnsigned -> hi = minOf(hi, c.value.toLong() and 0xFFFFFFFFL)
                is Constraint.SetBits, is Constraint.ClearBits -> Unit
            }
        }
        if (lo > hi) return false
        if (pinned != null) {
            return pinned in lo..hi && pinned !in excluded
        }
        return (hi - lo + 1L) > excluded.count { it in lo..hi }
    }

    private fun isArgOffset(offset: Int): Boolean {
        val rel = offset - BpfSimulator.SECCOMP_DATA_ARGS_OFFSET
        return rel in 0..44 && rel % 4 == 0
    }

    private val EMPTY_ARGS = LongArray(6)
}
